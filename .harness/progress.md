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

## 2026-12-23 — TASK-008 done: Stop the AWS key pattern matching across = and leaking value tails
- Pattern 15 accepts `=` only as trailing padding and takes unbroken runs whole, `{40,255}`, so `KEY=VALUE` keeps the key and hides the whole value. `mm_resolve` now merges overlapping built-in matches instead of dropping the later one (first review: the wider run left the end of a token joined by `/` or `+` visible).
- Accepted by the user: pieces under 40 chars after unknown keys (`sessionid=<32 hex>`) are visible again. Known limit: custom patterns never reach `mm_resolve`, and leaks of part of a custom token got more frequent. TASK-009 (todo, not started) fixes that and **blocks the 0.18.1 release**.
- 29 new specs (471 total), resolver check rewritten to the merge rule. Reviewer PASS on the third round. CHANGELOG Fixed, TODO → DONE. The GitHub wiki was not checked; its pattern and engine pages may need updating at release.
- Commits: 2987e08 (pattern), c11be85 (overlap merge), 8236e69 (docs), plus task bookkeeping. Branch `fix/008-stop-the-aws-key-pattern-matching-across`: user to push and open the PR.

## 2026-12-23 — TASK-005 done: Spike on a linear scan for the engine
- Two prototypes against today's `scan_one`: a failed-state memo and a reverse pass. Both gave identical output and are linear for every built-in. The user chose the memo (TASK-006) and accepted about 5% on normal text; the final design measured 2% to 4%, with noise up to about 6%.
- Four built-ins are quadratic, not two: `email`, `uri_with_password`, the key-name (`token=`/`password=`) pattern and the S3 presigned URL. TASK-006 is rewritten around this; TASK-007 has a note and needs refining if it ships first.
- Findings, limits and tables: `docs/spikes/TASK-005-forward-reverse-scan.md`; prototype: `benchmark/run_spike_fwd_rev.sh` (stops working once `scan_one` changes). Reviewer PASS on two rounds.
- No gem code changed: the slowness is still there until TASK-006. Branch `spike/005-spike-evaluate-an-re2-style-forward-reve`: user to push and take draft PR #67 out of draft.

## 2026-12-23 19:13 — TASK-009 handoff
- DONE: custom patterns match on the original text and merge with built-in matches in redact and scan (ext/data_redactor/matches.c, redact.c, scan.c), with 28 new specs, a custom-pattern benchmark and docs. 499 specs, resolver check, allocation gate and ASan fuzz pass. Review: FAIL. The branch is NOT ready to merge: it leaks in a case main hides ([0-9]+ [0-9]{4} on "host 10.0.0.1 4111 2222 end" leaves 2222; two more inputs in the next steps).
- NEXT (proposed, user has not approved it yet): 1) matches.c: also search the stretches between spans when a custom match overlaps another span; today both any_edge_splits_word in find_custom_matches and the splits_word test in search_joined_stretches skip them. Not built or measured. 2) Specs for that input, for [a-z0-9]+ [0-9]{4} on "mail a@b.co 1234 5678 end" and for co [0-9]{2}[.]|[0-9]{2}[.][0-9]{2}[.] on "a@b.co 11.22.", plus a random comparison with main using patterns that can start inside a built-in match (the 120,000-input one missed this). 3) CHANGELOG.md "up to 3%" is 3.5% measured; DONE.md "none shows anything that was hidden" is wrong as a general claim. 4) Free the match set before the Ruby calls that can raise in build_redacted (redact.c); match_hash in scan.c has the same small leak. Then measure CPU time again, rerun all checks and the review.
- BLOCKERS/QUESTIONS: go-ahead for the four fixes. Left alone on purpose: scan order of :matches over 64 KB (lib/data_redactor.rb, unchanged by this branch).

## 2026-12-23 21:29 — TASK-009 handoff
- DONE: third review was FAIL (no leak, but a slowdown for patterns without boundary: true or a fixed beginning). Fixed in b4e0fe5: ext/data_redactor/matches.c searches at most 256 characters (MAX_OVERLAP) at each end of what is already redacted, an upper limit as the user suggested. The reviewer's inputs now take the same time as on main, at most 1 ms more. Same commit: one character left visible when the match before it used it as its boundary. 554 examples, 0 failures; resolver check, allocation gate and ASan fuzz pass; no leak in 840,000 random inputs against main, with the limit at 256 and at 3 (exception: inputs where a pattern matched main's own placeholder, not looked into further).
- NEXT: 1) fourth review (harness:reviewer; same limits as before: no rm, nothing outside the project, own files in baseline_main/review4). 2) On PASS finish /harness:complete-task TASK-009. 3) User pushes the branch and opens the PR. 4) User deletes baseline_main/ (untracked; the comparison with main needs it until the review passes).
- BLOCKERS/QUESTIONS: is the remaining slow case acceptable? Text full of secrets under 512 characters: 60 KB of 500-character URLs take 171 ms with [a-z]+x (main 2 ms) and 23 s with [^,]+x (main 12 ms, but main also needs 21 s for that pattern on ordinary words). It is stated in CHANGELOG.md and DONE.md. Dead ends: searching a pattern without its boundary first (quadratic). Not checked: musl build, GitHub wiki.
- ON RESUME: Open question for the user, not answered yet (they had to leave): accept the remaining slow case (text packed with secrets under 512 characters)? Claude recommends accepting it, because [^,]+x is just as slow on main with ordinary words. Ask this first on resume, before the fourth review. Keep baseline_main/ until that review passes. The third review's full verdict was summarised to the user, not shown word for word.

## 2026-12-24 — TASK-009 done: Merge custom-pattern matches with built-in ones so no token end leaks
- Custom patterns match on the original text and merge with built-in matches in `redact` and `scan` (`matches.c`, `pattern_source.c`). Custom tokens joined to a run of 1 to 300 characters: 0 partly visible, 235 or 236 on main. With `boundary: true`, a token glued to other letters is still not matched, as on main.
- Accepted by the user: custom patterns that begin with a repeat, with no fixed start and no `boundary: true`, are slower on text packed with long matches (about 2 → 150 ms on 60 KB). Documented in README, `add_pattern` and CHANGELOG, and open in TODO.md as an area to improve.
- Reviewer PASS on the fourth round. Two docs-only commits: 43e238c before it, 44f227c after it for its one finding. Not checked: musl build, GitHub wiki.
- This was the task blocking 0.18.1. Branch `fix/009-merge-custom-pattern-matches-with-built`: user to push and open the PR, then delete `baseline_main/` (untracked, comparison files only).

## 2026-12-26 — TASK-006 done: Make scan_one linear on long runs with a failed-DFA-state memo
- `redact` on 64 KB of one letter: 8 s → 2.5 ms; 1 MB: 43 ms. Same matches as main. Normal text is 2 to 3% slower (limit: 5%). Engine 662ac27, new CI job `scan-diff-gate` 84588e8, TASK-005 prototype removed 4d5ab5a, docs after the review.
- Reviewer PASS on the first round. Its finding: patterns such as `(xx)*y` stay quadratic. No built-in was found to do that; stated in DONE.md and noted on TASK-011.
- The branch also carries TASK-011 (second C audit, after TASK-010) and the "Standalone C library" entry in TODO.md, both asked for by the user.
- User: push `perf/006-make-scan-one-linear-on-long-runs-with-a` and open the PR. After the merge, cancel TASK-007 (agreed with the user 2026-12-26). The new CI job has not run on GitHub yet.

## 2026-12-26 — TASK-006 correction after PR #71 was opened
- The entry above is wrong about normal text: that version was 11 to 13% slower as Ruby builds the gem (-O3). It had been measured at -O2. The CI check "Throughput-trend history" failed and showed it.
- Fixed in 3182632: the hot loop is a function of its own (`next_match`). Against main, the built gem now takes 9.4% less time on the log and 6.6% less on the JSON (GCC 11). Matches are unchanged.
- Second review of the new engine code: PASS, documentation findings only.
- User: push again, wait for CI on PR #71 to pass, then merge. After the merge, cancel TASK-007.

## 2026-12-26 18:55 — TASK-006 handoff
- DONE: the throughput check failed a second time on PR #71 (4.24x → 3.64x). With GCC 13, as on CI, the pushed version was no faster than main. 44fbd31 (local, not pushed yet) finds match starts with the DFA's first row: 25% less time on the log with GCC 13, 31 to 37% on log and JSON with GCC 9.4, 11 and 14. All tests and comparisons with main pass on it.
- NEXT: 1) user pushes 44fbd31 and this handoff. 2) Check CI on PR #71, above all "Throughput-trend history + PR comment". 3) Short review of 44fbd31, which the second review did not cover. 4) Give the user the corrected PR description (the speeds in the one sent before are out of date). 5) User merges, then cancel TASK-007.
- BLOCKERS/QUESTIONS: it is not explained why CI measured 14% below main when GCC 13 here showed a tie. If the check fails again, propose measuring main and the PR on the same runner (noted on TASK-010); ask the user before changing the check.

## 2026-12-27 14:49 — TASK-012 handoff
- DONE: 0.18.2 is released (TASK-006), and TASK-007 is cancelled. Then found that no precompiled gem since 0.7.2 loads (LoadError on require); only the source gem works. TASK-012 fixes it on fix/012-make-the-precompiled-gems-load, and CI now installs and uses the built gems. The first review failed on a README instruction; its three findings are fixed and tested (561 examples, x86_64 gems on glibc and Alpine, source gem on Ruby 2.7, 3.0 and 4.0).
- NEXT: 1) verdict of the second review; run it again if TASK-012 has no note with it. 2) /harness:complete-task TASK-012. 3) User pushes the branch, opens the PR, merges when CI is green. 4) Release 0.18.3 with rs-release, then install a published precompiled gem and require it.
- BLOCKERS/QUESTIONS: none. The dry run on ARM and macOS (run 52117245398) was before the last loader change; the release workflow repeats the check before publishing, so a new dry run is optional.

## 2026-12-27 14:50 — TASK-012 done: Make the precompiled gems load
- The second review passed. This replaces steps 1 and 2 of the handoff above.
- User: push fix/012-make-the-precompiled-gems-load and open the PR; merge when CI is green.
- Then release 0.18.3 with rs-release, and install and require a published precompiled gem.

## 2026-12-27 16:33 — TASK-012 fix after CI
- PR #72 failed on Ruby 3.2 to 4.0, only in spec/loading_spec.rb: Bundler got into the child process through BUNDLER_SETUP. Fixed in f00f14d; the full suite passes on 3.1, 3.2, 3.4 and 4.0.
- User: push, then merge PR #72 when CI is green, including the cross-compile smoke job, which was skipped so far.
- Then release 0.18.3 with rs-release, and install and require a published precompiled gem.

## 2027-01-01 — TASK-013 done: Stop the Railtie breaking requests on Rails tagged logging
- The Railtie adds redaction to the formatter the logger already has instead of replacing it, so requests work on Rails' default tagged logger (e1d7f5d). The lambda change c191119 was undone in e6af241 at the user's choice.
- Second review: PASS. It also showed that 0.18.3 on Rails 7.1 prints in clear on the `rails server` console and after `TaggedLogging.new(Rails.logger)`; this branch fixes that except for frozen formatters. Docs corrected in e247f30.
- Open in TODO.md without a task: lambda formatters run without `call`, frozen formatters on Rails 7.1, hand-set `Integrations::Logger` on a tagged logger, request IDs redacted in tags.
- User: push `fix/013-stop-the-railtie-breaking-requests-on-ra` and open the PR; CI covers Ruby 2.7 and 3.0, which were not run locally. Local main is one commit ahead of GitHub (41c6d92, the TASK-013 to 027 files); the branch contains it.
