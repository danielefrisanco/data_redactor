# DONE

Archive of completed work, moved out of [TODO.md](TODO.md) to keep that file to
open items only. The authoritative, line-by-line record of every user-visible
change is [CHANGELOG.md](CHANGELOG.md); this file keeps the *rationale and research
narrative* that doesn't belong in a changelog. Versions are noted where a change
shipped in a release.

---

## Multi-pattern matcher research → v19 engine (the production payoff)

The whole research arc (prototypes v1–v19, `prototypes/multi_pattern_matcher/`,
`docs/research_log.md`) converged on **v19**: a zero-dependency, pure-C engine
(NFA → bytecode → per-pattern lazy DFA + two selective merges) that is **2.3× over
pure-Ruby, ~11× over the old C, byte-for-byte equal to Ruby `gsub`**. 0.18.1 gave
up that parity in one place on purpose. It also redacts boundary-wrapped tokens
that share a single separator byte, which `gsub` skips (see "One-byte separators
serve both neighbours" below).

- **Prototype decision.** v7 (AC + BM + PCRE2 JIT) cleared the ≥2× bar but required
  `libpcre2-dev` with JIT — violates the zero-runtime-dependency rule. Abandoned in
  favour of the zero-dependency v8→v19 pure-C engine. v19 is the engine that
  shipped.
- **v18.1 EOL-at-buffer-end bug — FIXED (v19.1).** The lazy-DFA path dropped
  boundary-wrapped matches ending exactly at end-of-buffer (`OP_EOL` never fired in
  the position-independent closure). Fix: `scan_one` NFA-falls-back for start
  positions within `max_len` of the buffer end when the pattern carries `$`
  (`has_eol`), symmetric to the existing BOL fallback. Touches only buffer-tail
  bytes; hot path unchanged. `verify19.rb` is byte-for-byte equal to v15 on every
  payload (escape hatch removed).
- **Port into the gem (Gaps 1–5, shipped 0.10.0; minor bump, no API change).**
  - **Gap 1 — source of truth.** Built-ins live in `ext/data_redactor/patterns.{h,c}`;
    the engine table is built from them at `mm_init()`.
  - **Gap 2 — hybrid split (decided 2026-06-09).** The v19 engine handles ONLY the
    88 built-in patterns (all pure ASCII). **Custom patterns keep running through
    glibc `regexec`**, unchanged. Necessary, not just convenient: `name_pattern`
    emits multibyte-UTF-8 char classes (`[oOòóôõöø…]`) that glibc matches but the
    byte-level v19 parser can't — routing customs through glibc preserves the
    `José`/`Muñoz` match exactly. (`mm_add`/`mm_remove`/`mm_clear_custom` exist but
    are unused by the gem.)
  - **Gap 3 — thread-safety (0.13.0).** `engine_t` split into immutable shared
    compiled state and per-thread `scan_state_t` (NFA scratch, digit/IBAN cursors,
    lazy DFA cache) in a `__thread` block; `g_pattern_gen` invalidates a thread's
    cache on pattern-set change. Concurrency stress test added (a real race detector
    — fails 3/3 with `__thread` stripped).
  - **Gap 4 — selective merges.** Digit-group and IBAN-union passes are detected
    once at `mm_init()` over the fixed built-in set; moot under the hybrid split.
  - **Gap 5 — overlap resolution.** `mm_scan` emits raw events; `mm_resolve`
    resolves them. Originally an index-order greedy claim reproducing the old
    "earlier-index wins" behaviour byte-identically (decided 2026-06-09,
    differential-tested over 4000+ randomized inputs).
- **Longest-match-wins overlap policy (0.15.0, `feat/longest-match-resolver`).**
  `mm_resolve` now keeps the longest CORE span at each position; equal-length ties
  go to the lower pattern-id. A drop-in swap of the resolve sort key + keep-rule —
  `mm_scan` and the hot path untouched, throughput unchanged (2.38× on the 1 MB
  log). Deliberate behaviour change: redacts *more* when uncertain (a 40-char AWS
  secret is redacted whole rather than leaking bytes past a shorter prefix),
  aligning with Onigmo/PCRE/RE2/Hyperscan.
- **Linear `mm_resolve` (0.18.1, `fix/mm-resolve-linear`; C audit finding 3).**
  The keep-rule checked each event against *every* kept span on the assumption
  that match counts are modest, but dense 64 KB chunks raise 9–13k raw events, so
  resolve cost more than the scan (21.5 ms vs ~3.5 ms per chunk of `a@b.co `).
  Kept spans are ascending in start and non-overlapping, hence ascending in end,
  so only the last kept span can overlap: one comparison, compacted in place,
  no second `qsort` or malloc. Zero-length events (none of the built-ins emit one)
  are now dropped. Keeping one at the start of a kept span, as the old rule did,
  would break the last-span invariant. Differential-tested byte-identical to the
  old resolver on 3,208 inputs (11.6 MB, ~218k matches, `redact` + `scan`). Dense
  chunks 2–5.6× faster, sparse input unchanged. Two guards keep it that way. A
  spec compares a dense chunk against a match-free one (ratio ~6.4 when
  quadratic, ~1.1 when linear, fails above 3). The `resolve-gate` CI job
  (`benchmark/ci_resolve_check.c`) checks `mm_resolve` against a brute-force
  oracle over fixed and seeded-random event lists, including zero-length events
  the Ruby API can't produce. Mutation-tested: dropping the zero-length guard,
  going back to pattern-order processing, and an off-by-one in the overlap test
  each fail it.
- **Linear scan on long runs (unreleased, `perf/006-make-scan-one-linear-on-long-runs-with-a`; TASK-006, design from the TASK-005 spike).**
  `scan_one` tries a match at every start byte and runs the DFA until it dies. On a
  long run that keeps the DFA alive but never matches, every start read the rest of
  the run again: 64 KB of `x` took 8 s in one `redact`, and 1 MB an estimated 2 minutes. That
  is a way to stall any service that redacts text it receives. The first suspects,
  `aws_secret_access_key` and the digit patterns, were wrong. Profiling found four
  others: `email`, `uri_with_password`, `keyname_anchored_secret` (on `tokentoken…`) and
  `aws_s3_presigned_url` (on its own host, repeated).

  An attempt still alive after 32 bytes is now handed to `next_match_remembering`, which
  records the DFA state at each offset. A later attempt that reaches a recorded state at
  the same offset would read the same bytes to the same end, so it stops there. Past the
  run, `next_match` takes over again. 64 KB of `x` takes about 3 ms and 1 MB about 45 ms,
  and 16 → 32 KB takes 1.5 to 2.0 times as long for all four patterns on five shapes. It
  needs 4 bytes per input byte per thread (256 KB for a full window) from the first long
  run on.

  Normal text got faster, not slower. The loop that tries start after start is now a
  small function of its own, so its variables stay in registers. Inlined in `scan_one`,
  even the current offset went through memory. It also finds the next possible start with
  the DFA's first row, one lookup per byte, instead of a bitmap test. 1 MB of log lines
  against the old engine: 36% less time in the built gem with GCC 11, 34% with GCC 9
  (released gems) and 25% with GCC 13 (CI). JSON: 31% with GCC 11 and with GCC 9.

  Three earlier versions were slower and were replaced. The second reached a PR with a
  measured cost of 2 to 3%, but it was measured at `-O2`. Ruby builds with `-O3`, where it
  was 11 to 13%, and the throughput trend check caught it. The third was 7 to 15% faster
  with GCC 9, 11 and 14 but no faster with GCC 13, and the check failed again. So time an
  engine change with more than one compiler. `run_scan_diff.sh time` now uses Ruby's
  flags. It also aligns every function and times a second copy of the old engine as a
  control, because link order alone moved identical copies by up to 5%.

  Same events as the old engine on every input the spec suite sends (10,554) and on
  24,000 fuzz inputs built from the patterns' own openings. The `scan-diff-gate` CI job
  (`benchmark/ci_scan_diff.c`) keeps checking that against the same source with the
  remembering off. It also breaks the engine on purpose in four ways and fails if that
  goes unnoticed. Three specs guard the timing (32 KB against 16 KB, under 3 times).

  **`CHUNK_SIZE` is still needed**, but no longer for the time of the built-ins: it
  bounds the memory of a call, and custom patterns run on `regexec` in the same call.
  What a linear scan makes possible is in TODO.md.

  Not covered, two shapes that stay quadratic: a pattern with no upper length that ends
  in `$`, which always runs on the NFA, and one that repeats a group of two or more
  characters, such as `(xx)*y` on a run of `x` (32 KB takes 1.2 s). The engine remembers
  one state per offset, and there the attempts keep arriving in different ones. No
  built-in ends in `$` that way, and none was quadratic in the spike's 15,603 inputs of
  repeated text, but that is a search, not a proof. Custom patterns don't use this
  engine.
- **Embedded NUL round-trips (0.18.1, `fix/003-fix-embedded-nul-truncating-redact-and-s`; C audit finding 2).**
  `redact_builtins` already tracked the output length, but the result was built
  with `rb_str_new_cstr` and the custom stage used `strlen`/`regexec`, so the first
  `\0` ended the string and dropped everything after it, secrets included.
  Results are now built with explicit lengths. The audit suggested `REG_STARTEND`
  for the customs, but musl's `regex.h` doesn't define it (checked on
  `alpine:3.20`) and musl is a release target. So `replace_all_matches` and
  `scan`'s collect loop now run `regexec` on each NUL-delimited segment and copy
  the NULs through. A NUL is a non-alphanumeric byte to the built-in engine too,
  so treating it as a boundary for customs is consistent.
- **One-byte separators serve both neighbours (0.18.1, `fix/004-fix-boundary-wrapped-token-leaking-after`).**
  Every second boundary-wrapped token leaked when one byte separated them
  (`"123456789,987654321"` → `"[REDACTED],987654321"`), which is exactly what CSV
  columns and ID-per-line dumps look like. The wrapper
  `(^|[^0-9A-Za-z])(CORE)([^0-9A-Za-z]|$)` consumes the trailing separator, and
  the engine reproduced `gsub` on purpose. `scan_one` resumed at the full span end,
  and `scan_digit_group` put its cursor there too, rescuing only `\n`-separated
  digit runs. The 2026-09-18 audit had marked one-byte separators as fine, but it
  only checked cards and emails, which aren't wrapped. Both cursors now stop at the
  CORE end, so the boundary byte works like a lookahead. That makes the digit
  group's `\n` special case redundant, and it is gone. This is a deliberate break
  from `gsub` parity that only ever redacts more. Custom `boundary: true` patterns
  were never affected: `regexec` restarts at the cursor, where `^` matches. The spec
  joins three tokens of each of the 14 shapes that win resolution with `" "`, `","`
  and `"\n"`, and checks name, tag and offset. 41 of its 46 examples fail on the
  old engine.
- **Overlapping windows for large inputs (0.18.1, `fix/001-fix-chunk-boundaries-leaking-unredacted`).**
  Inputs over 64 KB were cut into disjoint chunks (at the last `\n`, else at
  exactly 64 KB) and each was scanned alone. Scoping on 2026-12-13 measured what
  the 2026-08-08 repro only suggested. Every cut leaked, the last one included: 4
  of 4 planted secrets survived a 5-chunk input, for both cut types, and a key
  split anywhere from 1 to 19 bytes in leaked. A hard mid-line cut exposed every
  pattern. A newline cut exposed the two whose match can hold a `\n`
  (`keyname_anchored_secret`'s `[[:space:]]*`, `microsoft_teams_webhook`'s
  `[^/ ]+`). Chunking itself has to stay: the engine is quadratic on a long
  alphanumeric run (64 KB of `x` takes 8 s), so a whole-input pass is not an
  option. The fix is a commit limit in C (`_redact_window`, `_scan_window`). Each
  window is scanned whole, but only matches starting before the limit are applied,
  and the next window starts where they end. The limit sits `CHUNK_OVERLAP` (1 KB,
  more than the longest bounded match, jwt at 773 bytes) before the window end,
  moved back to just after nearby whitespace so the next window starts on a token
  boundary. Custom patterns run after the built-ins on the rewritten buffer, so
  the limit is carried through each custom pass (`cut_t`). The bytes past it stay
  original, which means a custom match straddling it moves it forward by exactly
  that many input bytes. Eight built-ins and every custom pattern are unbounded,
  so no fixed overlap covers them. A match that reaches the window end may have
  been cut short, so the window doubles and the pass repeats. Left open: an
  unbounded match longer than the overlap that the window cannot see at all, such
  as an email whose `@` lies past the window end. Measured after review: a
  1742-byte presigned URL in minified JSON leaked at 4 of 28 positions around
  the limit, so the output does not always equal a whole-input pass. A 4 KB
  overlap closed that case (+6% on 4 MB) but is still not a bound; the full fix
  is a linear engine (TASK-006, above) without windows (TODO). A Ruby-only fix was rejected
  because it scans each window twice. Re-scanning costs about 1.5%, and 256 KB
  takes the same time as one whole pass. Of the 11 new specs, 10 fail on the old
  code; the commit-limit sweep has no counterpart there.
- **No value tail left after `key=` (0.18.1, `fix/008-stop-the-aws-key-pattern-matching-across`).**
  `aws_secret_access_key` was `[A-Za-z0-9/+=]{40}`. With `=` in the class,
  `password=QQQ…` is one run, so the 40-byte block started in the key name, before
  the `keyname_anchored_secret` match, and `mm_resolve` kept it because it starts
  earlier. Whatever was left of the run came out in the clear. The TODO entry
  (2026-12-13) blamed the overlap with the keyname pattern, but `SOME_VAR=` and
  `sig=`, which that pattern doesn't know, leaked the same way, and
  `AWS_SECRET_ACCESS_KEY=` plus a real 40-char key lost its last 4 characters.
  So the pattern had to change; merging overlapping matches on its own still
  leaked under unknown keys and hid key names. `=` is now accepted only as
  trailing padding. That alone moved the 40-byte blocks to the start of the value
  and made 825 values longer than 40 bytes, in 20,000 random inputs, keep a longer
  tail (length mod 40), so the run is now taken whole, `{40,255}`, with the same
  255 cap as the other greedy tails.

  The wider match then exposed an older resolver flaw, caught in review: a run
  takes in the start of a token joined to it by `/` or `+`, and `mm_resolve`
  dropped the token's own, later match, leaving its end in the clear. Of 4,800
  such inputs, 1,447 leaked part of the token before this work and 3,452 with the
  wider pattern alone. `mm_resolve` now merges overlapping matches into one span
  instead of dropping the later one, which brings that to 0. It is still one
  comparison per event. `benchmark/ci_resolve_check.c` checks it against a
  byte-by-byte definition of the rule.

  Visible value bytes, before → after: 677,537 → 270,938 on 20,000 random
  `key=value` inputs, and 518,123 → 201,721 on 20,000 that mix tokens, paths and
  long runs with random joiners. Every byte hidden before and visible now is a
  separator, sits in an unbroken piece under 40 bytes, or is past the 255 cap.
  The pieces under 40 are the accepted cost (`sessionid=<32 hex>`,
  `sig=<24>=<24>`): they were redacted only when they and the `=` together reached
  40. A piece that reaches 40 with its own padding still redacts.

  Not covered: custom patterns, which run after the built-ins on the rewritten
  text and never reach `mm_resolve`. A custom token joined by `/` or `+` to a run
  of 1 to 300 characters was partly visible at 49 of 300 lengths before and at 237
  with this change (joined directly: 49 and 236). Fixed in the same release, next
  entry.

  Speed, old and new builds alternated: no slowdown on 1 MB of log lines,
  dense emails, 9-digit IDs or one base64 run. Lines of nothing but
  `sessionid=<32 hex>` are 23% slower (119 → 146 ms/MB), because a failed run is
  retried from each byte (TASK-006); that is still cheaper than 39-char runs,
  whose cost didn't change.
- **Custom matches merge with built-in ones (0.18.1, `fix/009-merge-custom-pattern-matches-with-built`; also C audit findings on the double `regexec` loop in `scan` and the output over-allocation).**
  Custom patterns ran on the text the built-ins had already rewritten, so a
  built-in match that took part of a custom token left the rest unmatched and
  visible. They are now matched on the original text (`matches.c`) and their
  events go through the same `mm_resolve`, with ids after the built-ins'. `redact`
  and `scan` share one match set and one rewrite. This also corrected `scan`,
  which mapped offsets back through the built-in rewrite only and so was wrong
  after an earlier custom match.

  Matching on the original text alone loses tokens the old order found, in two
  ways. A match reaching out of a built-in one can use up the start of the next:
  `[0-9]+ [0-9]{4}` on `10.0.0.1 4111 2222` takes `1 4111` and leaves `2222`. And a
  pattern that checks what is next to it is put off by a character that is about
  to be redacted: `emp1234` in `AKIAIOSFODNN7EXAMPLEemp1234` with
  `boundary: true`, or `#1234` in `a@b.co#1234`. So where either can happen, what is
  left between the matches is searched again with brackets next to it, as a
  placeholder would put there, pattern by pattern in registration order. A first
  version did this only next to a match ending inside a word; the review found
  the other cases.

  Which stretches need it is decided from the matches and from the pattern's
  source (`pattern_source.c`): which neighbours can block it, and which characters
  a token can start and end with. The search also skips ahead with `strstr` to the
  fixed text a pattern starts with, if it has any.

  Dead end: skipping ahead with a second regex, the pattern without its boundary
  check, was faster still on normal text but quadratic on a long run of letters or
  digits. `[a-z]+x` with `boundary: true` took 2 s and not 11 ms on 16,000 `a`s,
  because without the boundary a match can start at every one of them. The second
  review caught it; the specs now compare the two times.

  The third review found the same for patterns without a boundary, when a built-in
  match covers the run: `[a-z]+x` on a URL with a 60,000-character password took
  19 s, before 2 ms, because the old code only saw the placeholder. So no more than
  `MAX_OVERLAP` (256) characters are searched at each end of what is already
  redacted (the user's idea: no token is that long). A token with more than that
  inside a match can still show its other end, as before. What is left is text full
  of matches just short enough to be searched whole: 60 KB of 500-character URLs
  take `[a-z]+x` 171 ms, before 2 ms, and `[^,]+x`, which also runs on through the
  spaces, 23 s, before 12 ms. That is no new worst case for `[^,]+x`: it took and
  takes 21 s on 60 KB of ordinary words. The user accepted this for 0.18.1; the
  README says how to avoid it, and making it faster is open in TODO.md.

  Naming: the user chose the built-ins' rule (longest match at the start, ties to
  the lower id, so to the built-in). It needs every single match, not merged
  spans, which is why the events are resolved once at the end.

  Runs of 1 to 300 characters before a custom token: 0 partly visible, for every
  joiner. Compared byte by byte with the previous version on 840,000 random joins of
  tokens and separators, 640,000 of them with random patterns: nothing it hid is
  visible now, except in inputs where a custom pattern had matched the letters of
  a placeholder itself (52 of the 200,000 with ordinary patterns, 0.6% with random
  ones; those inputs were not looked into further). The same with `MAX_OVERLAP` set
  to 3, so that these short inputs reach it. A smaller version of that comparison is
  in the specs. An old heap overflow went away with the code it was in: a pattern
  that can match nothing (`x*`) wrote past the output buffer.

  Cost in instructions per call on 60 KB of log lines, before → after: no custom
  patterns, unchanged; one starting with fixed text, `redact` -1% and `scan` -8%;
  `[0-9]{6}` with `boundary: true`, +8% and -12%; a `name_pattern`, +11% and -10%;
  one with a hand-written boundary that doesn't occur, -14% and -22%. Most of the
  `redact` cost is glibc reading the original text, 25% longer here than the
  redacted one: about 80% of it for `[0-9]{6}`, where the second search is 0.1% of
  the total. That can't be saved, since the text `redact` used to skip is where
  the leak was.
- **Ship hygiene.** 256-example rspec suite green against the new engine;
  `extconf.rb` builds with no new dependency on glibc + musl/Alpine; end-to-end
  bench: 1 MB log **0.87 → 7.27 i/s** (~8.4× throughput; from 4× slower than pure
  Ruby to 2.25× faster).

### Bound greedy tails (0.14.1, `feat/bound-greedy-tails`)
Bounded the open-ended tails of seven Tier-2 token patterns at `RE_DUP_MAX` (255):
`jwt`, `grafana_api_token`, `ssh_public_key`, `bearer_token`, `anthropic_api_key`,
`openai_project_api_key`, `sendgrid_api_key`. Restores a finite `max_len`, removes
the O(N²) worst case. **Policy: redaction-for-safety (flat, not per-call optional)**
— a 255-cap already redacts the whole front of any realistic token; only a
crypto-dead tail of an >255-char token survives. Tier-1 URL/email tails left
unbounded (delimiter-terminated, a different risk class). Each bounded pattern got
an over-255 positive spec.

### Legal check before shipping the BM implementation (2026-06-02)
No copying. `build_bm_tables` + `bm_find` is the Horspool (1980) bad-character-only
variant (~20 lines, textbook). Onigmo's `bm_search` uses the same algorithm because
it *is* the algorithm; structural similarity is inevitable. No attribution or
rewrite needed.

### Divergence ledger (ported engine vs original gem)
1. **Single-pass original-frame emission** — `mm_scan` scans the original input once
   and emits CORE-frame `(pattern_id, start, length)` directly, replacing N
   `regexec` passes with coordinate-mapping. Simpler and faster.
2. **Directly-abutting tokens with no separator** (accepted; see TODO.md) — a
   boundary-wrapped pattern can miss a match where the original buffer has no word
   boundary that a `[REDACTED]`-created boundary would have provided. ~2% of
   adjacency-heavy synthetic inputs; irrelevant in real text.
3. **Custom patterns bypass the selective merges** — customs always go through glibc
   `regexec` (`find_custom_matches`), even a pure-digit/IBAN-prefix regex.
4. **Overlap policy is longest-match-wins** (0.15.0); since 0.18.1 partly
   overlapping matches merge instead of the later one being dropped.

---

## Full thread safety

- **Custom-pattern lock (0.12.0, `feat/custom-pattern-lock`).** Plain
  `pthread_mutex_t` around the custom-pattern array; critical sections kept
  `rb_raise`-free so the mutex can't leak via longjmp. Linked `-lpthread` on glibc.
  Closed a latent race that becomes load-bearing once the GVL is released.
- **Per-thread engine scan state (0.13.0, `feat/gvl-release` Step 1).** Immutable
  shared compiled/DFA state vs per-thread `scan_state_t` in a `__thread` array,
  lazily grown; `g_pattern_gen` drops a thread's cache on pattern-set change. 286
  specs + a differential gate (~6000 inputs byte-for-byte vs baseline) +
  gen-invalidation specs. 0 allocations/scan steady state; ~3% lower small-input
  throughput (the indirection — recovery tracked in TODO.md).
- **Release the GVL during long redactions (0.13.0, Step 2).** `redact` releases the
  GVL via `rb_thread_call_without_gvl` around the built-in v19 pass for inputs ≥ 4
  KB; smaller inputs run inline. Custom glibc loop stays under the GVL. New parallel
  large-input spec is a real race detector.
- **Lower the per-thread DFA memory floor (0.13.0).** Lazy-DFA `states_cap` start
  64 → 8. Per-thread DFA ~3.2 MB → ~0.86 MB (−73%); throughput within noise.
- **Free per-thread scan state on thread exit (0.13.0).** Heap `thread_block_t`
  registered with a `pthread_key_t` destructor; RSS flat (~0.22 KB/thread) over 500
  churning threads, plus a spawn-join stress spec.
- **README** updated: per-thread engine state + GVL-release for large inputs +
  runtime-registration guarantee.
- **Per-call re-entrancy (0.17.1, `feat/per-call-reentrancy`).** The 0.13.0 split
  put *all* mutable scan state in a per-thread `__thread` cache — safe under the
  GVL, but the selective-merge cursors (`digit_last_end`, `iban_last_end`) were
  genuinely per-*call* state hiding in a per-*thread* struct, so concurrency only
  held because each thread reached a different cache. Why finish it: that shape
  can't extend to Ractors (no `__thread` model for per-Ractor engines), and the
  GVL-released path (≥4 KB, already live since 0.13.0) was relying on `__thread`
  being the *only* thing keeping concurrent scans apart. The fix follows the
  industry-standard regex-engine layering (RE2/Hyperscan/PCRE2): immutable
  compiled program (shared) + reusable scratch/DFA cache (per-thread) + a
  caller-owned per-call context. `scan_state_t` keeps the reusable DFA + NFA
  scratch; a new `scan_ctx_t` holds the two cursor arrays, stack-allocated (VLA
  sized to `g_eng_n`) once per `mm_scan`. Output is byte-for-byte identical
  (334 specs incl. a new merge-cursor-isolation spec under parallel GVL-released
  digit/IBAN load). Side benefit: the per-thread cache base is now fetched once
  per scan instead of per pattern, lifting the generation-guard indirection out
  of the inner loop (partial recovery of the ~3% small-input cost — see TODO).
  **Still open for full Ractor support:** point the ctx's cache pointer at
  per-Ractor storage instead of `__thread` (no second refactor needed — the shape
  already allows it), and the remaining `mm_scan` scratch (NFA lists) would move
  too. Tracked under TODO §"Widen the GVL-free region" / Ractors.
- **No Ruby API under the custom-pattern mutex (0.18.1, `fix/002-fix-deadlock-when-a-raise-escapes-the-cu`; C audit finding 1).**
  0.12.0 kept the *writers'* critical sections `rb_raise`-free but not the
  readers'. `_redact` and `_scan` read `enable_bits` with `NUM2INT` per custom
  pattern, `_scan` built each custom match's hash, and `_custom_patterns`, which
  `build_enable_bits` calls on every public `redact`/`scan`, built its whole result,
  all with the raw pthread mutex held. A raise longjmped past the unlock, and the
  next caller blocked in `pthread_mutex_lock` *holding the GVL*, so no thread ran
  again and `Timeout` couldn't fire. A raise isn't the only hazard: any Ruby call
  that lets another thread take the GVL deadlocks the same way. So `rb_ensure`
  (`custom_patterns_with_lock`) is only the backstop, and the real fix is that the
  locked bodies are plain C. `copy_enable_bits` copies the whole array into an
  `ALLOCV_N` buffer before locking (GC-owned, so a raising `#to_int` leaks
  nothing), and also runs before `RSTRING_PTR`, because `#to_int` is user code.
  `scan` records custom hits as offsets into one byte arena, because the working
  buffer is rewritten and a pattern's name can be freed once the lock drops, and
  builds the hashes after unlocking. `_custom_patterns` `strdup`s a snapshot.
  Specs run each case in a child process killed after 15 s, since the old failure
  freezes the parent too. Both hang on the old engine. A new multi-pattern
  `scan` spec gives the same output on the old engine and the new one. The audit's
  "fuse `scan`'s two `regexec` loops" is still open: it touches the same code, but
  it is a performance change, not part of this fix.

---

## Patterns added

- **Distinctive-prefix API keys (0.6.1), tag `:credentials`:** Anthropic
  (`sk-ant-api03-`), OpenAI (`sk-proj-`), GitLab PAT (`glpat-`), DigitalOcean PAT
  (`dop_v1_`), Databricks (`dapi`), Sentry DSN (modern + legacy `KEY:SECRET@`).
  HashiCorp Vault service (`hvs.`) + batch (`hvb.`) tokens, Terraform Cloud
  (`atlasv1`). Skipped: Heroku (plain UUIDv4, covered by `uuid_v4`), Okta/PagerDuty
  (no stable prefix → FP risk), Azure SQL hostname (not a secret), DataDog
  (deferred — needs a context-aware prefix).
- **Assignment-style key-name-anchored secrets (0.14.0).** Redact a value by the
  *name of the field* it's assigned to (`PASSWORD=…`, `api_key: …`), not by the
  secret's own format. Key words: `password`, `passwd`, `pwd`, `secret`, `token`,
  `api_key`, `apikey`, `access_key`, `client_secret` (case-insensitive via explicit
  char-class expansion). Compound keys both ways. Redacts only the **value**, keeps
  the key (greppable logs) via a `keyname_anchored[]` tier + emit-block strip rule.
  Requires `=`/`:` so prose ("reset your password") never matches; unquoted values
  need ≥6 chars to cut FPs like `FLAG=true`. Out of scope: `*_URL=` (too generic),
  `%PWD%` templates (references, not assignments). The `=>` separator, originally
  deferred, shipped in 0.18.1 (see below).

---

## Roadmap items shipped

- **Tagged categories (0.2.0)** — 8 tags + `:custom`, `redact(only:/except:)`,
  `DataRedactor.tags`/`TAGS`/`UnknownTagError`, C-level bitmask filtering.
- **User-supplied custom patterns (0.3.0)** — `add_pattern`/`remove_pattern`/
  `custom_patterns`/`clear_custom_patterns!`, strict POSIX-ERE validation
  (`InvalidPatternError` at registration), `:custom` reserved tag, registration-order
  execution after built-ins.
- **Configurable placeholder (0.4.0)** — plain `"***"`, `:tagged`
  (`[REDACTED:CONTACT]`), `:hash` (`[CONTACT_a3f9]`, djb2).
- **Hashrocket separator for key-name-anchored secrets (0.18.1)** — `=>` joins
  `=`/`:`, so symbol-keyed `Hash#inspect` output (`{:password=>"…"}`, Ruby 3.4's
  spaced `{:token => "…"}`) redacts like dotenv/YAML. The emit-block strip rule
  now skips the `>` too, keeping the whole separator visible. Only the alternation
  widened — `=` still matches — so no existing match changes. Not covered: string
  keys (`{"password"=>"…"}`, JSON `"password":"…"`), where the closing quote sits
  between the key word and the separator.
- **Length-aware placeholder (0.15.1)** — `:length` (`[REDACTED:16]`) and
  `:tagged_length` (`[REDACTED:CONTACT:16]`), where the number is the byte length
  of the core match (boundary chars excluded, consistent with `:hash`). Two new
  `placeholder_t` modes, one `sprintf` each; additive values on the existing
  `placeholder:` keyword — patch bump, no API/behaviour change.
- **Report / dry-run mode (0.5.0)** — `scan` returns `{ redacted:, matches: [...] }`
  with byte offsets into the original string.
- **Pattern-level allowlist (0.6.0)** — `only:`/`except:` accept Symbols (tags) and
  Strings (names); `except:` wins on overlap; single-pass per-pattern enable bits.
- **Rails / Rack integration (0.7.0)** — `Integrations::Logger`,
  `Integrations::Rails.filter`, `Integrations::Rack` (soft-required, zero deps).
- **Hash / JSON / object traversal (0.8.0)** — `redact_deep`, `redact_json`
  (pure-Ruby walker over the C `redact`).
- **Name-pattern helper (0.9.0)** — `DataRedactor.name_pattern(first, last,
  middle:)` returns a POSIX ERE String with baked-in boundary, optional separators,
  and bidirectional diacritic folding.
- **Claude / OpenAI integration (0.11.0)** — `Integrations::Claude` /
  `Integrations::OpenAI` `.redact_messages` + `.redact_response`; deep-copy (never
  mutate), pass non-text blocks through, forward `only:`/`except:`/`placeholder:`,
  no SDK dependency.
- **`#redact` refinements (0.16.0)** — `require "data_redactor/refinements"` +
  `using DataRedactor::Refinements` adds `#redact` to String (→ `redact`) and
  Hash/Array (→ `redact_deep`). Chose **refinements over a global monkeypatch** so
  the sugar is lexically scoped — no collision risk, apps that don't opt in are
  untouched. `DataRedactor.redact` stays the primary API.
- **RubyLLM transparent integration (0.17.0)** — `Integrations::RubyLLM.install!`
  prepends `RubyLLM::Protocol#render` and deep-redacts the rendered request payload
  before it's posted. **Why `Protocol#render`:** since `main` moved payload assembly
  into a per-provider protocol layer, `render` is the single point where every
  provider (Anthropic/OpenAI/Gemini/Bedrock/Responses) has its final request Hash —
  one hook covers them all, shape-agnostically (`redact_deep`), so it also scrubs
  file contents and shell-command output an agent fed back as tool results (inlined
  as strings). **Why a monkeypatch:** RubyLLM exposes no public seam to rewrite the
  outbound body — `setup_middleware` is private, the `instrumenter` hook is
  observe-only, and `after_tool_result` callbacks can't mutate (return value
  discarded). #765 (Faraday-middleware option) would give a clean seam, but crmne
  "already implemented in main" was wrong (verified: not there) and the issue was
  reopened. **Guard rails:** opt-in `install!` (no surprise patching on require),
  idempotent, dev-time version pin + fail-fast at install if the version is
  unsupported or `Protocol#render` moved. **Known gap:** base64 attachments and
  URL-referenced files aren't redacted (encoded/remote — patterns can't see them).
  Form A (per-call `DataRedactor.redact`) stays the recommended default; this is the
  transparent fallback until #765 lands.
- **Rails Railtie — zero-config onboarding (unreleased)** — `require
  "data_redactor/railtie"` wires both Rails surfaces on boot: the Logger formatter
  and a `filter_parameters` entry, tunable from an initializer via
  `config.data_redactor.*`. **Why in-gem and opt-in rather than a separate
  `data_redactor-rails` gem:** the Railtie is a wiring layer over the two
  integrations that already existed, so a second gem to version, release, and
  document was overhead for ~60 lines; requiring the file explicitly keeps Rails a
  dev dependency and preserves the zero-runtime-deps rule, matching the soft-require
  pattern every other integration follows. **Why wrap rather than replace the
  formatter:** apps that use lograge or a JSON formatter would otherwise silently
  lose it, so the initializer runs `after: :initialize_logger` and nests the app's
  formatter inside ours. **BroadcastLogger:** on Rails 7.1+ `Rails.logger` is
  routinely an `ActiveSupport::BroadcastLogger`, which writes to each sink directly
  — a formatter assigned to the broadcast never runs, so the Railtie descends and
  wraps each sink. Found by a spec asserting redacted bytes actually reach the IO
  rather than only asserting formatter class. Two Rails-specific gotchas are
  encoded in the specs: `config.data_redactor.only`/`except` must be read with
  `[]` (both are Enumerable methods, so `OrderedOptions`' reader returns a method
  result instead of nil), and the Railtie's `config.data_redactor` is one object
  shared by every app booted in a process, so multi-boot specs reset it in place.
- **Railtie works with tagged logging (unreleased,
  `fix/013-stop-the-railtie-breaking-requests-on-ra`).** The wrapper described
  above had no `tagged` / `push_tags`, so requests raised on Rails' default tagged
  logger. The specs used a plain `::Logger` and never sent a request. The Railtie
  now adds redaction to the formatter object itself, with
  `singleton_class.prepend` rather than `extend`: an extended module sits below a
  `call` defined on the object and would skip redaction without a sound. Rails 7.0
  copies the formatter with `dup` for `tagged` without a block, which drops the
  module (and on a lambda the options too), so the module overrides `dup`; the
  first version of the fix printed secrets in clear there. A wrapper forwarding
  the tag methods was tried and rejected, because it printed the outer tag twice.
  Frozen formatters still get the wrapper. Redaction sits on `call`, so a proc
  run another way is not redacted. Giving procs a new lambda closed that but left
  Rails 7.1's `Rails.logger` holding the old formatter, which leaked to the
  console and the log file, so it was reverted. The limit is open in TODO.md.
- **Distribution / QoL** — published to RubyGems (0.5.0, 2026-05-08); CI matrix
  Ruby 3.1–3.4 on Linux glibc + musl; OIDC trusted publisher; 100% YARD docs +
  GitHub Pages deploy; README thread-safety note + Shields.io badges; precompiled
  binaries via `rake-compiler-dock` (6 native gems, 0.7.2); CHANGELOG + SemVer
  (0.1.0); CI/release actions bumped to Node-24-compatible versions; `release:
  published` trigger dropped from `ci.yml`.
- **`extconf.rb` glob** — `$srcs = Dir.glob(...)` so adding a module needs no
  Makefile change.

### musl/Alpine build verification (2026-06-10)
`memmem`/`_GNU_SOURCE`, the digit/IBAN merges, and the EOL fallback compile clean
and match correctly on `ruby:3.3-alpine`. Surfaced + fixed a real load-time bug
(0.10.1): `hashicorp_vault_batch_token`'s `{138,300}` exceeds POSIX `RE_DUP_MAX`
(255) — glibc accepts it, musl's `regcomp` rejects it, so the native musl gem raised
at `require`. Capped to `{138,255}`. A musl *load*-and-smoke CI job (`musl-load`)
now `require`s the gem and smoke-tests redaction on `ruby:3.3-alpine`, so this
class can no longer ship undetected.

### ASan/UBSan memory-safety gate (`ci/fuzz-asan-harness`)
The v19.1 `OP_EOL` out-of-bounds read — an EOL-anchored match probing one byte
past the buffer end — was found by AddressSanitizer and is invisible to the Ruby
specs (it never corrupts output, only reads a redzone). A new CI job builds the
matcher engine standalone under `-fsanitize=address,undefined
-fno-sanitize-recover=all` and drives it over an adversarial corpus (anchors
flush to buffer bounds, empty/one-byte inputs, all-boundary runs, max-length
`{m,n}` tokens, truncated multibyte tails) plus a seeded splitmix64 fuzz loop,
including the custom-pattern add/scan/remove lifecycle (use-after-free territory).
Deterministic (fixed corpus + fixed seed), so it's a hard gate like alloc-gate,
not a flaky coverage-guided fuzzer. `benchmark/ci_asan_fuzz.c` +
`benchmark/run_asan_fuzz.sh`; mirrors the `ci_alloc_gate.c` standalone-build
pattern (include `matcher.c`, link `patterns.c`, no Ruby).

### Throughput-trend history + PR comment (`ci/throughput-trend-viz`, fixed in `fix/throughput-trend-comment-perms`)
The in-PR `throughput-gate` enforces a hard ratio floor but keeps no history, so
slow drift across many small PRs would be invisible. The `throughput-trend` job
records the C/pure-Ruby ratio over time and posts it as a PR comment.

The first cut used `github-action-benchmark`; it shipped to main and produced no
comment. Two reasons, both instructive: that action's `comment-always` posts a
**commit** comment (commits API, needs `contents: write`), not a PR-thread
comment, and the job had only `contents: read` — so the POST was rejected while
the action still logged success (silent no-op). PR-thread comments are explicitly
"future work" in that action, never implemented. So the action was dropped
entirely in favour of a self-contained comparator (`benchmark/throughput_trend.rb`)
+ the built-in `gh` CLI.

Design that shipped: (1) **ratio only** — absolute i/s swings 5–15% with runner
speed, so it's untrackable; the ratio cancels runner speed, so a drop in it is a
real engine regression. The gate emits the ratio JSON as an opt-in side effect
when `BENCHMARK_JSON` is set, only on a passing run. (2) **No gh-pages** — the
`docs` job already owns Pages via the Actions deploy path (single source), so
history lives in `actions/cache` as a plain JSON series; nothing is committed or
pushed. (3) **Sticky PR comment** — `throughput_trend.rb` compares the current
ratio to the previous point and emits Markdown; a step upserts it on the PR via
`gh api` (one comment per PR, marker-identified, edited in place). It posts even
when the compare step fails, so a regression is visible. (4) **Only main advances
the series** — `APPEND=1` and the cache save are gated on push-to-main, so PR
runs compare against the baseline without polluting it. (5) A **>10% drop** makes
the comparator exit non-zero (pipefail propagates it through the `tee`), failing
the job.

### Ruby 2.7/3.0 floor backed by CI (`ci/ruby-floor-matrix`, 2026-08-07)
The gemspec has promised `required_ruby_version >= 2.7` since 0.1.0 while CI
tested 3.1–3.4 — the floor was an untested claim, and the open question was
whether to back it or raise it to 3.1. Backed it: both Rubies turned out to be
green as-is, no source changes. Verified before writing any workflow by running
the real suite in `ruby:2.7` and `ruby:3.0` containers (344/344 each), and by
parse-checking every `.rb` under Ruby **2.6** — nothing in `lib/` or `spec/` uses
3.x syntax, and the C extension only touches long-stable API
(`rb_ary_new_capa`, `rb_thread_call_without_gvl`). Keeping the floor is
deliberate: legacy Rails apps stuck on old Rubies are prime redaction candidates,
and they are the ones that most need it.

Three findings shaped the job, and all three are why it is separate from `test`
rather than two more matrix entries:

1. **`ubuntu-latest` cannot be used.** ruby/ruby-builder publishes 2.7/3.0
   binaries for `ubuntu-22.04` and `ubuntu-24.04` only; the 26.04 assets start at
   3.2. The alias advancing would break exactly these entries, so the job pins
   `ubuntu-24.04`. Those tarballs bundle their own OpenSSL 1.1.1w (checked by
   unpacking them into a bare `ubuntu:24.04` container), so TLS to rubygems.org
   works despite 24.04 shipping OpenSSL 3.
2. **The committed lockfile is unusable at the floor** — it pins Rails 7.2, which
   requires Ruby >= 3.1. The job deletes it and resolves fresh; both Rubies land
   on Rails 7.1, the last release supporting 2.7, so the Railtie specs run too.
3. **Bundler must be pinned per entry.** setup-ruby's `bundler: Gemfile.lock`
   default reads `BUNDLED WITH` (2.6.9) and only caps that value when the input
   was `latest`/`default` — so it would try to install a Bundler needing Ruby
   >= 3.1 and fail before `bundle install` ever ran. Pinned to the last release
   supporting each Ruby: 2.4 on 2.7, 2.5 on 3.0.

### RubyLLM integration rebuilt on the public request hook (0.18.0, `feat/ruby-llm-before-request`)
0.17.0 shipped transparent redaction as a `prepend` onto `RubyLLM::Protocol#render`,
chosen only because RubyLLM exposed no public seam to rewrite an outbound request.
We tracked [crmne/ruby_llm#765](https://github.com/crmne/ruby_llm/issues/765) as the
fix that would let the patch go. It was closed 2026-08-12 as superseded by 2.0's
instrumentation surface — which is observe-only; `Connection#instrument_request`
publishes provider/method/url/status and not the body, so it cannot rewrite a
payload. The middleware hook was never coming.

2.0 shipped the seam under another name. `Chat#before_request` receives the fully
rendered payload as the **last** step of `Protocol#render` — after formatting, the
`provider_options` deep-merge and server tools — and discards the callback's return
value, so hooks mutate in place. That is strictly better than middleware for us: a
mutable Hash, after all provider formatting, with no patch. The integration is now
`chat(...)` (a drop-in for `RubyLLM.chat`), `attach!(target)` (chat, `Agent`, or
`acts_as_chat` record) and `hook(...)` (the callback itself). Nothing is
monkeypatched, and the cost is that coverage is per chat: RubyLLM has no global
callback registry, so the app-wide guarantee of `install!` is gone by choice.

The hook contract drove two core additions. `before_request` ignores return values,
so `redact_deep` — which copies — would have meant building a parallel structure
just to overwrite the original; hence `redact_deep!`. And running it against a real
2.0 checkout exposed a bug **the old fake could never show**: a blanket walk redacts
the model id, because dated ids like `claude-haiku-4-5-20251001` end in eight digits
and `dutch_bsn` matches them, so every request would have been rejected by the
provider. The 0.17.0 patch had the same flaw and its spec used `claude-opus-4-8`,
which has no digit run. That produced `skip_keys:`, deliberately a denylist —
anything unlisted is still redacted, so an unfamiliar provider field cannot leak
silently — defaulting to `[:model]` here.

A side quest paid off twice. `Agent` delegated every Chat callback except
`before_request`, which we reported as
[crmne/ruby_llm#872](https://github.com/crmne/ruby_llm/issues/872); an outside
contributor fixed it in #876 rather than us pushing a patch. That fix then set a
trap: `Agent#chat` is "the wrapped Chat, **or the chat record in Rails mode**", and
the new delegation is unconditional, so a Rails-mode agent answers
`respond_to?(:before_request)` with true while the call forwards to a record that
defines no such method. Checking `respond_to?` first would have raised
`NoMethodError` from 2.0 onward on a path that worked before the upstream fix, so
`resolve` hops `chat` → `to_llm` first and only then trusts the hook.

Verified against the published `ruby_llm` 2.0.0.rc2 gem, not a checkout: hooks still
run last and still discard return values, the payload is still an unfrozen Hash, and
all four entry points redact. The shape never exercised before — **tool-call
arguments** — behaves correctly: arguments and tool results are scrubbed while `id`,
`name` and `tool_use_id` survive, which matters because the provider validates that
correlation. Known limitation recorded there: a numeric-only tool id
(`toolu_012345678`) would match a national-ID pattern, since `_` is a boundary; real
Anthropic and OpenAI ids are mixed alphanumeric and unaffected, and `skip_keys:` is
the escape hatch. The opt-in real-gem spec, written to skip until 2.0 existed,
un-skipped itself on release day and passed — the whole point of writing it.

### Ruby 4.0 in the matrix + `ruby-head` early warning (`ci/ruby-floor-matrix`, 2026-08-07)
The TODO item behind this was written as "ruby-head / 3.5-preview job — Ruby 3.5
ships December 2026", which reality had already overtaken: the next Ruby shipped
as **4.0**, and 4.0.6 was current while the matrix still stopped at 3.4. So the
gem's *ceiling* was as untested as its floor had been, for the opposite reason.

4.0 needed no source changes — 344/344 in a `ruby:4.0` container — so it joined
`test` as a plain supported release rather than an experimental entry. But the
first CI run failed anyway, on a gap the container test could not see: the
committed lockfile pins nokogiri 1.18.10 (via railties → actionpack), whose
`required_ruby_version` caps at `< 3.5.dev`, and `bundler-cache: true` installs
with `deployment true`, which forbids re-resolving. The local `bundle install`
had no such constraint, so it silently re-resolved and looked like a pass. **A
lockfile can only serve the Rubies inside its narrowest dependency's
`required_ruby_version` window** — 3.1–3.4 sit inside nokogiri 1.18's window,
4.0 does not — so the 4.0 entry resolves its own set (nokogiri 1.19, Rails 8.1,
Railtie specs included) while the rest keep the cache. Verifying a
`bundler-cache` entry locally means reproducing `deployment true`, not just
running `bundle install`.

The head job (`ruby-next`) is deliberately not a `test` matrix entry with
`continue-on-error`: it needs a different dependency set. Rails is excluded,
because railties pulls actionpack → nokogiri, which has no precompiled gem for
head and routinely fails to build against it — a failure there would abort the
job before the C extension was ever compiled, destroying the only signal the job
exists for. The Railtie spec (the one file with a bare `require "rails"`) is
skipped there and stays covered by `test` and `rails-matrix` on every released
Ruby. `bundler: default` uses the Bundler head ships, since the committed
lockfile's pins are all older than head's world.

The head job paid for itself on its first run: it caught `integrations/logger.rb`
raising `LoadError`, because Ruby 4.0 demoted `logger` from a default gem to a
bundled one and this gem declares no runtime dependencies. Every other job missed
it — they all have railties, and activesupport declares `logger`. Fixed by
soft-requiring it rather than taking a runtime dependency (a caller assigning the
formatter necessarily holds a `::Logger`, so their own require defines the
constant), with a subprocess spec that stubs `Kernel#require` to fail for
`"logger"`, since the gem is already loaded in the spec process.

Left open, and now unblocked: native gems still cover 3.1–3.4, so 4.0 users get
the source gem. `rake-compiler-dock` 1.12.0 (already locked) cross-compiles 4.0 —
tracked in TODO.md to land with a release.

### Spec split by concern (2026-08-08, `refactor/split-spec`)
`spec/data_redactor_spec.rb` had reached 1,830 lines and 13 top-level `describe`
blocks. Split along those existing seams into nine files (patterns, filtering,
placeholders, custom patterns, scan, deep-walk, name-pattern, chunking, thread
safety); 345 examples before and after, byte-identical bodies, verified by a
split script asserting no line was dropped or duplicated.

The bootstrap was the part worth writing down. The project had no `spec_helper.rb`
at all, and `.rspec` was **gitignored** — so the conventional
`--require spec_helper` bootstrap would have been untracked, green locally and
broken in CI, with the failure landing on whoever next cloned the repo rather
than on the commit that caused it. Moved to the standard bundler layout instead:
`.rspec` committed, `.rspec_status` ignored in its place.

The one real coupling was the `redacted?` helper, `def`d inside the `.redact`
group and therefore invisible to siblings — fine in one file, a silent
`NoMethodError` the moment the group moves. It now lives in
`spec/support/redaction_helpers.rb` as a module included from `spec_helper.rb`,
which is also what makes CLAUDE.md's "use the `redacted?` helper" rule true
project-wide rather than only inside the block that happened to define it.
`name_redacted?` stayed local to `name_pattern_spec.rb`, its only consumer.

---

## C extension refactor
`data_redactor.c` (1047 lines) split into `tags.h`, `patterns.{h,c}`,
`placeholder.{h,c}`, `custom_patterns.{h,c}`, `redact.{h,c}`, `scan.{h,c}`, and a
60-line `data_redactor.c` entry point. Pure structural change; all specs green.

---

## Performance research (the road to v19)
The detailed narrative — why the old engine was O(N²), confirmed from glibc and
Onigmo source — is preserved in git history and `docs/research_log.md`. Summary of
what shipped on the way:

- **0.x perf fixes (`fix/redact-performance`, 2026-05-23).** B — `strstr` literal
  pre-filter (54/88 patterns); G — chunk inputs > 64 KB in the Ruby wrapper, bounding
  glibc's per-call O(N); buffer-sizing fix; deep-scan offset fix (repl_log in
  original-input coords). B: ~25–30% faster across the board; G: linear scaling for
  large inputs (10 MB: 56 s → ~15 s). Honest conclusion at the time: still 3–5×
  slower than pure Ruby — Onigmo's built-in Boyer-Moore pre-filter was structurally
  faster than a manual `strstr`. That gap is what the v19 engine finally closed.
- **Root cause confirmed.** glibc `re_search_internal` allocates an O(N) state-log
  per call before matching; the per-pattern loop over a shrinking buffer is
  Σ(N−cursorᵢ) ≈ O(N²/2). The bug was glibc's calling convention, not our loop —
  fixable only by calling `regexec` less (chunking/pre-filter) or not at all (the
  combined matcher → v19).
- **Engine survey** (options A–J) recorded in history: RE2 (not multi-pattern),
  Hyperscan (x86-only), Aho-Corasick (literals only), Onigmo (MRI-coupling +
  identity cost) — no portable, multi-pattern, regex-subset C library exists, which
  is exactly why the combined matcher (v19) was built in-house.

---

## Benchmarks
- **Suite (`benchmark/`, on `feat/benchmarks`):** `support/corpus.rb` (payload
  builders + pure-Ruby baseline, reads `BUILTIN_PATTERN_SOURCES`/`BOUNDARY` live),
  `throughput.rb`, `per_pattern.rb`, `vs_pure_ruby.rb`, `scaling.rb` (1 KB → 50 MB),
  `README.md`. `vs_alternatives.rb` skipped — no comparable maintained Ruby gem.
- **Post-v19 numbers (2026-06-10, 0.10.1):** vs_pure_ruby 1.6–2.4× faster small
  strings, 2.1× on 1 MB; throughput ~7 MB/s flat 1 KB→50 MB (confirms O(N)). README
  gained a Benchmarks section; `benchmark/` confirmed excluded from the built `.gem`.
- **CI gates.** Zero-allocation hot-path gate (`benchmark/ci_alloc_gate.c`,
  0.13.0) — interposes `malloc`/`realloc`/`calloc`, asserts 0 allocs/scan; a
  deterministic hard gate, run under both glibc and musl. Throughput-regression gate
  (`benchmark/ci_throughput_gate.rb`, 0.14.1) — gates on the C-engine **ratio** to a
  pure-Ruby gsub loop (`MIN_RATIO=1.5`; cancels runner variance) with a correctness
  guard.

---

## Paper (`paper/`, research/experience report)

The paper is about the *work* — replacing the redaction engine under production
constraints — not a gem changelog. Sole author; Claude used as a directed instrument
(disclosed, not credited). Draft is `paper/main.tex` (acmart, ~14 pp, builds clean).

- **Benchmark rigor + one operating point (2026-06-18).** Hardware/OS/Ruby/glibc
  versions pinned in `paper/data/environment.md`. The original headline table spliced
  two operating points (fast engines at performance-clock-under-boost, glibc baseline
  at an older powersave draft) and carried a caveat. We re-ran the slow glibc baseline
  at a verified `performance` governor (`density_sweep_glibc_perf.csv`, reps=10) so the
  table is a single consistent comparison; the powersave draft is retained for
  provenance only. The re-run confirmed the baseline was understated by ~1.1–1.5× under
  powersave but changed no conclusion — glibc stays ~an order of magnitude above every
  shippable engine, and the crossover/ordering were identical under both clocks.
- **Profiling evidence (Callgrind).** Instruction-attribution study
  (`prototypes/.../profile_*`) that *disproved* the original "allocation is the
  bottleneck" account: glibc cost is automaton eval (~73%) + per-call search setup
  (~26%), allocation <1%. The paper reports the corrected, measured account; the
  override is recorded in the AI-use appendix.
- **Bibliography verified (2026-06-18).** Every entry checked against DBLP / arXiv /
  publisher: BLARE (PACMMOD 2023), HybridSA (OOPSLA 2024), RE\# (POPL 2025), PCRE-JIT
  (Herczeg, CGO 2014). Only BLARE is cited; the rest are verified leads kept uncited.
- **Drafting complete.** All sections written; AI-use methodology appendix +
  acknowledgments disclosure; affiliation/CCS metadata; prototype-vs-in-gem
  reconciliation; plain-language opener + a glossary of engines/terms.
- **arXiv-ready (2026-06-19).** Two external review passes addressed: exact
  per-thread memory bound (~0.86 MB, was "well under a megabyte"); boundary-wrap
  semantics clarified and rendered as a clean \texttt{} block; readability pass on
  the densest sentences. Author read the full draft and signed off on the AI-use
  appendix. `make dist` emits the upload file `frisanco-fastest-engine-2026.pdf`.
- **Submitted to Software: Practice and Experience (2026-06-19).** Experience Report,
  **Manuscript ID 7985366**, status "In Screening." Submitted via Wiley Free Format
  (no template reformat needed) as a LaTeX bundle + compiled PDF. Added the fields
  Wiley requires: ORCID (0009-0008-4503-9933), funding statement, conflict-of-interest
  disclosure (author maintains the library under study), AI-use disclosure in the
  Methods section naming the model, and a "Data Availability Statement" linking the
  repo. Cover letter framed it as an experience report and named the scope fit. Exact
  submitted snapshot is git tag `paper-spe-submit`.
  - **arXiv not done:** first-submission endorsement is required and the author has no
    institutional email or endorser, so all CS categories are gated. Deferred; S:P&E
    allows a preprint, so it can be added later.

---

## Promotion (done)
RubyGems push (0.5.0, 2026-05-08); GitHub repo topics; Shields.io badges; YARD docs;
README thread-safety note; `examples/` (12 runnable scripts + index README,
repo-only) — incl. `rails_logger.rb`, a dependency-free Logger + Rack
end-to-end request demo (closes #22).

### GitHub wiki (2026-07-05)
Set up the project wiki so the README can stay a focused entry point while deeper
material lives one click away. Eight pages: Home (with a source-of-truth table),
Pattern Catalogue (grouped by tag/country rather than one row per pattern — the
per-index truth stays in `patterns.c`), C Engine Internals (NFA → bytecode → lazy
DFA, the v19 story, links `docs/research_log.md`), Integration Guides
(Logger/Rails/Rack/Claude/OpenAI), a **dedicated RubyLLM page** promoted as the
flagship LLM integration (per-call + transparent `install!` with its caveats),
Custom & Name Patterns cookbook, Performance & Benchmark methodology, and FAQ.
Kept DRY: pages link back to CHANGELOG/DONE/README and the GitHub Pages API docs
rather than restating them. Same commit promoted RubyLLM higher in the README
(Usage + use-case list) and added a wiki-pointer line near the top.
