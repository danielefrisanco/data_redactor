# Progress log

Append-only. Newest entry at the bottom. Written by `/harness:handoff` and `/harness:complete-task`.

## 2026-10-31 — TASK-003 done: Fix embedded NUL truncating redact and scan output
- `redact`/`scan` results built with explicit lengths; custom patterns run `regexec` per NUL-delimited segment (musl has no `REG_STARTEND`).
- NUL specs for built-in, custom, `boundary: true` and `scan` offsets; CHANGELOG, README, TODO → DONE updated.
- Commits: 855d3d2 (fix), plus task bookkeeping. Branch `fix/003-fix-embedded-nul-truncating-redact-and-s` — user to push and open the PR.

## 2026-11-20 — TASK-004 done: Fix boundary-wrapped token leaking after a one-byte separator
- `scan_one` and `scan_digit_group` now resume at the end of the core token, so a single separator byte is the boundary for both neighbours; the digit group's `\n` special case is gone. Deliberate break from `gsub` parity, only redacts more.
- `patterns_spec.rb`: the three repro strings, a left-boundary negative, and 14 winning shapes × `" "`/`","`/`"\n"` checking name, tag and offset (41/46 fail on the old engine). README limitation removed, CHANGELOG Fixed, TODO → DONE.
- Commits: 5ce456a (fix), plus task bookkeeping. Branch `fix/004-fix-boundary-wrapped-token-leaking-after` — user to push and open the PR.

## 2026-12-13 — TASK-002 done: Fix deadlock when a raise escapes the custom-pattern mutex
- No Ruby API call runs under the custom-pattern mutex any more. Enable bits are copied before locking, `scan` builds its hashes after unlocking, and `_custom_patterns` builds from a snapshot (scope widened by the user). Every locked body runs through `custom_patterns_with_lock`, which unlocks via `rb_ensure`.
- Specs: raise inside `_redact`/`_scan`, then a `redact` that must return, each run in a child process killed after 15 s (both hang on the old engine). A multi-pattern `scan` spec gives identical output on the old engine and the new one. CHANGELOG Fixed, TODO → DONE.
- Commits: 821f1e4 (fix), plus task bookkeeping. Reviewer PASS. Branch `fix/002-fix-deadlock-when-a-raise-escapes-the-cu` — user to push and open the PR.

## 2026-12-13 — TASK-001 done: Fix chunk boundaries leaking unredacted tokens
- Scoping (notes before the fix): every 64 KB cut leaked, the last one included, for both newline-aligned and hard mid-line cuts. Chunking must stay because the engine is quadratic on long alphanumeric runs.
- Inputs over 64 KB are now walked in windows that overlap by 1 KB. The C functions `_redact_window`/`_scan_window` apply only matches that start before a commit limit, the limit is carried through the custom passes, and the window doubles when a match reaches its end. Speed is unchanged. Not complete: a match over ~1 KB with no whitespace can still leak at a cut (presigned URL probe, 4 of 28 positions); tracked in TODO under the quadratic-engine entry.
- 11 window-boundary specs in `chunking_spec.rb` (10 fail on main). Reviewer PASS, including a 60-input differential fuzz. CHANGELOG Fixed, TODO → DONE, plus two new TODO findings (`password=` tail leak, quadratic runs).
- Commits: be22dfb (fix), 4bd2272 (TODO findings), plus spec wording and task bookkeeping. Branch `fix/001-fix-chunk-boundaries-leaking-unredacted`: user to push and open the PR.
