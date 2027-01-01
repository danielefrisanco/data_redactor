# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.18.4] - 2027-01-01

### Fixed
- **The Railtie no longer breaks requests on Rails' tagged logger.** Since 0.18.0,
  an app with `data_redactor/railtie` and a tagged logger, Rails' default, raised
  `NoMethodError` (`tagged` / `push_tags`). The Railtie now adds redaction to the
  formatter the logger already has instead of putting a wrapper object in its
  place. Tags are redacted with the rest of the line, so a request-id tag, being a
  UUID, shows as `[REDACTED]`. The logger's formatter is therefore no longer
  replaced by a `DataRedactor::Integrations::Logger` (unless it is frozen), and
  another logger sharing that formatter object is redacted too. Known limit: a
  lambda formatter is redacted when run with `call`, as Ruby's Logger does, but
  not when run another way (`[]`, `yield`, `>>`, `curry`).
- **Rails 7.1 no longer prints secrets in clear through `Rails.logger`'s own
  formatter.** Since 0.18.0 the Railtie redacted the log file there, but not the
  console output `rails server` adds, nor a logger made with
  `ActiveSupport::TaggedLogging.new(Rails.logger)`. Known limit: with a frozen
  formatter, Rails 7.1 still prints in clear on those paths.

## [0.18.3] - 2026-12-27

### Fixed
- **The precompiled gems load.** Since 0.7.2, `require "data_redactor"` raised
  `LoadError` with every precompiled gem (Linux and macOS): it looked for the extension
  in the place where the source gem compiles it, not in the folder of the running Ruby
  version. Only installs that compiled the source gem worked. A release is now published
  only after each precompiled gem was installed and used on its own platform.

## [0.18.2] - 2026-12-27

### Fixed
- **Long unbroken runs no longer take seconds.** The time to redact or scan one long
  run of characters without spaces grew with the square of its length: 64 KB of one
  letter took 8 s, and 1 MB an estimated 2 minutes, enough for one request to stall a
  service that redacts what it receives. It now grows with the length: about 3 ms and
  45 ms. Four patterns were affected: `email`, `uri_with_password`,
  `keyname_anchored_secret` and `aws_s3_presigned_url`. The matches are the same as
  before. A thread that meets such a run keeps up to 1 MB more memory, usually 256 KB.
  Custom patterns run on another engine and don't change.

### Changed
- **Normal text is faster too:** 1 MB of log lines or JSON takes a quarter to a third
  less time, depending on the compiler. The matches are the same as before.

## [0.18.1] - 2026-12-24

### Added
- **`=>` (hashrocket) separator for key-name-anchored secrets.** `{:password=>"…"}`
  and Ruby 3.4's spaced `{:token => "…"}` (symbol-keyed `Hash#inspect`) now redact
  the value like `=`/`:` do, keeping the full `=>` visible:
  `{:password=>"[REDACTED]"}`. String keys (`{"password"=>"…"}`) are not matched.

### Fixed
- **Long values after `key=` no longer keep their last characters.** The AWS
  secret-key pattern accepted `=`, so its 40-character match could start inside
  the key name and end before the value did: `AWS_SECRET_ACCESS_KEY=<40 chars>`
  left the last 4 characters visible, and `password=`, `token=` and `api_key=`
  with a long value left up to 39. A match no longer runs across `=`, so the key
  name also stays readable: `AWS_SECRET_ACCESS_KEY=[REDACTED]`. Unbroken runs
  longer than 40 characters are redacted whole, up to 255 per match, instead of in
  40-character blocks that left a tail; `scan` reports one longer match for them.
  A run over 255 characters can still leave up to 39. **Redacts less in one
  case:** text whose unbroken pieces between `=` signs are all under 40 characters
  is no longer redacted by this pattern, even if it is longer in total:
  `sessionid=<32 hex>`, or `sig=<24 chars>=<24 chars>`. It used to be, mostly,
  only because the pieces and the `=` together reached 40 characters. A piece that
  reaches 40 with its own `=` or `==` padding still redacts. Keys the gem
  recognises (`password=`, `token=`, …) still redact values from 6 characters.
- **Overlapping matches no longer leave part of a secret visible.** When two
  patterns matched overlapping text, the one starting later was dropped, and any
  of it past the end of the first stayed in the clear: a long path segment
  followed by `/john.doe@example.com` could leave the end of the address. The two
  now merge into one redaction covering both. `scan` reports it as one match,
  named after the longest match at its start, with `:value` covering the whole
  merged text.
- **Custom patterns now merge with built-in ones too.** They used to run on text
  the built-ins had already redacted, so when a built-in match took part of a
  custom token, the rest of the token stayed visible: with `EXAMPLE-suffix-[0-9]+`
  registered, `AKIAIOSFODNN7EXAMPLE-suffix-12345` gave `[REDACTED]-suffix-12345`.
  They are now matched on the original text, and again on what other matches leave
  over, so a token hidden before is still hidden. This also changes `scan`: a built-in
  match inside a custom one is no longer listed separately, `:value` is always the
  original text (it could contain `[REDACTED]`), and `:start` is right after an
  earlier custom match too. When both match exactly the same text, the built-in
  still names it. A custom pattern no longer matches inside a placeholder. In a
  match longer than 512 characters, a custom token is looked for only in the first
  and last 256.
  Speed on log lines: a pattern that starts with fixed text (`EMP-[0-9]{6}`) is now
  looked for by that text first. With one of those, `redact` is as fast as before
  and `scan` 7% faster; with ten, `redact` takes 42% less time and `scan` 56% less
  on a 256 KB log. One that starts with anything else can make `redact` slower,
  because it now reads the original text and not the shorter redacted one: by 8%
  with `[0-9]{6}` and `boundary: true`, by 11% with a `name_pattern`, by up to 35%
  with `[a-z]{1,20}-[0-9]{4}` when every line has an email. `scan` is about 10%
  faster with the first two. Nothing changes without custom patterns.
  **Slower on text that is mostly secrets:** a pattern that begins with a repeat and
  has neither fixed text at the start nor `boundary: true` is tried from every
  character of a secret. `[a-z0-9]+@corp\.com` takes about 150 ms on 60 KB of
  500-character URLs with passwords, before 2 ms; with `boundary: true` it takes
  7 ms. If the repeat also accepts punctuation (`[a-z0-9._%+-]+@corp\.com`) and the
  passwords contain it, `boundary: true` brings it down to 35 to 90 ms only. See
  "Keeping patterns fast" in the README.
- **A custom pattern that can match nothing (`x*`) no longer corrupts memory.** It
  inserted a placeholder at every position and wrote past the end of the output
  buffer, which could crash the process. Empty matches are now ignored.
- **Inputs over 64 KB no longer leak a secret cut by a chunk boundary.** `redact`
  and `scan` split large inputs into 64 KB chunks and scanned each on its own, so
  a token straddling a cut came out in the clear at every cut. A long single line
  was cut mid-token (`AKIAIO` | `SFODNN7EXAMPLE` → full AWS key emitted), and even
  a newline-aligned cut separated `password:` from a value on the next line. Large
  inputs are now walked in windows that overlap by 1 KB: each window sees the
  whole token, and each match belongs to the window it starts in, so `scan`
  reports it once. A match that runs past a window's end grows the window. Speed
  is unchanged. Not yet covered: a match longer than about 1 KB with no
  whitespace (e.g. a long presigned URL in minified JSON) can still leak where it
  crosses a cut.
- **Embedded NUL bytes no longer truncate the output.** `redact` and `scan`
  built their result as a C string, so everything after the first `\0` was
  dropped, including any secret in it: `redact("before\0after AKIA… tail")`
  returned `"before"`. Every byte now round-trips, and custom patterns also match
  after a NUL. A custom pattern never matches across a NUL; it acts as a
  boundary.
- **Every boundary-wrapped token in a one-byte-separated list is redacted.** When
  two bare-digit national IDs or SSNs shared a single separator, the second one
  leaked: `"ids: 123456789,987654321"` → `"ids: [REDACTED],987654321"`, and the
  same for space- and newline-separated lists. The separator byte now counts as the
  boundary for both neighbours, so CSV columns and ID-per-line dumps redact in
  full, each token with the tag it gets on its own. This deliberately departs from
  Ruby `gsub` semantics and only ever redacts more.
- **A raise during `redact` or `scan` no longer freezes the process.** The C
  extension read the `enable_bits` array, built `scan`'s match hashes and built
  `custom_patterns`' result while holding the custom-pattern mutex. A raise there,
  such as `NoMemoryError` or a non-integer enable bit, skipped the unlock, so the
  next `redact` or `scan` on any thread blocked holding the GVL and the whole VM
  hung, `Timeout` included. No Ruby API runs under the mutex any more: the enable
  bits are copied before it is taken, matches are copied out and turned into Ruby
  objects after it is released, and an `rb_ensure` unlocks it on any exit.
- **Overlap resolution is linear, not quadratic.** Picking the final set of
  matches compared each candidate against every match already kept, so text dense
  with short tokens spent longer resolving than scanning (a 64 KB chunk of
  `a@b.co ` lines raises ~9k candidates). Each candidate is now checked against
  the last kept match only. Output is unchanged; dense input redacts 2–5.6×
  faster (10 MB of dense emails: 3.5 s → 0.6 s).

## [0.18.0] - 2026-09-10

### Added
- **RubyLLM integration rebuilt on the public request hook.**
  `Integrations::RubyLLM.chat(...)` is a drop-in for `RubyLLM.chat` that returns a
  chat whose every request is redacted; `attach!(target)` does the same for a chat,
  an `Agent`, or an `acts_as_chat` record you were handed (it finds the chat inside
  whichever you pass); `hook(...)` returns the callback itself. All three sit on
  `Chat#before_request` (ruby_llm 2.0+), which receives the fully rendered payload
  and lets a callback edit it in place — **no monkeypatching**. This is the only way
  to scrub tool results, which an agent inlines into the next request and the user
  never typed. Redaction is per chat and applies to the rendered payload only, so
  the stored conversation is untouched. RubyLLM runs the hooks on conversation
  **compaction** requests too (`Protocol#compact`), so the history a summarisation
  call sends is redacted as well.
- **`skip_keys:` on `redact_deep`, `redact_deep!` and `redact_json`.** Hash keys
  whose values are left verbatim, matched by name at any depth (Symbol and String
  keys are equivalent) and skipping the key's whole subtree. For structural fields
  a receiving API validates. It is a denylist, not a filter — anything unlisted is
  still redacted, so an unfamiliar field cannot slip through. The RubyLLM hook
  defaults to `skip_keys: [:model]`: dated model ids such as
  `claude-haiku-4-5-20251001` end in eight digits, which the national-ID patterns
  match, and a provider rejects a redacted model id.
- **`DataRedactor.redact_deep!` — in-place deep redaction.** The sibling of
  `redact_deep` for callers that must scrub the structure they were handed rather
  than return a copy: hooks and middleware whose return value is discarded (a
  `ruby_llm` `before_request` hook is the motivating case). Mutates and returns the
  same Hash/Array; only container contents change — hash keys are untouched and
  String leaves are replaced rather than mutated, so frozen leaves are safe. Raises
  `ArgumentError` on anything that is not a Hash or Array, pointing at `redact` /
  `redact_deep`. The copy-returning methods are unchanged.
- **Rails Railtie — zero-config onboarding.** `require "data_redactor/railtie"`
  (e.g. `gem "data_redactor", require: "data_redactor/railtie"`) now wires both
  Rails surfaces automatically: the redacting Logger formatter and a
  `config.filter_parameters` entry. Everything is tunable from an initializer via
  `config.data_redactor.{logger,filter_parameters,only,except,placeholder}`, and
  either surface can be switched off. The logger initializer runs *after*
  `initialize_logger` and **wraps** the app's existing formatter rather than
  replacing it, so lograge/JSON formatters keep working; it descends into
  `ActiveSupport::BroadcastLogger` and wraps each sink, since a formatter set on
  the broadcast itself never runs. Already-wrapped formatters are left alone.
  Rails is a development dependency only — the gem keeps zero runtime deps, and
  the file is loaded only when the app requires it.
- **CI: the Ruby 2.7 floor is now tested, not just claimed.** New `ruby-floor`
  job compiles the C extension and runs the full suite on Ruby 2.7 and 3.0 — the
  bottom of the `required_ruby_version >= 2.7` range, which the 3.1–3.4 `test`
  matrix never covered. It pins `ubuntu-24.04` (ruby-builder has no 2.7/3.0
  binaries for 26.04) and resolves dependencies without the committed lockfile,
  which pins a Rails that requires Ruby >= 3.1. No source changes were needed:
  both Rubies were already green.
- **CI: Ruby 4.0 is tested, and `ruby-head` is watched.** 4.0 joins the `test`
  matrix as a supported release (green as-is, no source changes) — resolving its
  own dependency set, since the committed lockfile's nokogiri caps at
  `< 3.5.dev` and `bundler-cache` installs frozen — and a new
  allow-failure `ruby-next` job compiles the extension and runs the specs
  against `ruby-head` so C-API or stdlib breakage surfaces months before a
  release week rather than during one. `ruby-next` excludes Rails: nokogiri has
  no precompiled gem for head, and letting it fail there would mask the signal
  the job exists for. Precompiled binaries still cover 3.1–3.4 only, so Ruby 4.0
  installs the source gem for now.
- **Project wiki.** Set up the GitHub wiki as the home for deep material so the
  README stays a focused entry point: pattern catalogue (grouped by tag/country),
  C engine internals (NFA → bytecode → lazy DFA, the v19 story), integration
  guides, a dedicated RubyLLM page (per-call + transparent `install!`), custom /
  name-pattern cookbook, benchmark methodology, and FAQ. README now links to it
  and promotes RubyLLM higher in Usage and in the use-case list.

### Removed
- **`Integrations::RubyLLM.install!` (transparent mode).** It prepended
  `RubyLLM::Protocol#render`, an internal that only ever existed in ruby_llm 2.0
  pre-release, and its whole justification was that RubyLLM exposed no public seam
  to rewrite an outbound request. 2.0 exposes one (`Chat#before_request`), so the
  monkeypatch is gone. `install!` still exists for one release and raises a message
  naming `chat` / `attach!`; it will be deleted in the next minor. The upstream
  request we were tracking for this, [crmne/ruby_llm#765](https://github.com/crmne/ruby_llm/issues/765),
  was closed on 2026-08-12 as superseded by 2.0's instrumentation surface — which is
  observe-only and does not solve payload rewriting, but `before_request` does.
  Removing a shipped public method would normally force a major bump; this one
  lands in a minor because `RubyLLM::Protocol` exists in no *stable* `ruby_llm`
  release. The only versions carrying it are the 2.0 release candidates published
  days before this change, so `install!` worked for nobody on 1.x and for almost
  nobody on 2.0 — and `attach!` covers the same ground on the same versions.

### Changed
- **Engine re-entrancy: selective-merge cursors are now per-call, not per-thread.**
  The digit-run and IBAN-union passes kept their non-overlap cursors in the
  per-thread scan cache; they now live in a stack-allocated context, one set per
  `mm_scan` call. Output is byte-for-byte unchanged — this is an internal
  threading change with no API or behaviour difference. It makes the C engine
  genuinely re-entrant (a prerequisite for Ractors and for widening the
  GVL-free region) rather than relying on thread-local storage to keep concurrent
  scans apart, and lifts the per-thread cache lookup out of the per-pattern inner
  loop. New spec asserts merge-cursor output stays call-private under parallel
  GVL-released digit/IBAN load.

### Fixed
- **`Integrations::RubyLLM.install!` now states the version it actually needs.**
  It declared `~> 1.16`, but `RubyLLM::Protocol` — the chokepoint it prepends —
  exists only in the 2.0 line; the 1.x series assembles the request
  inside `Provider#complete`. On a real `ruby_llm` 1.16.0 the version check
  passed and the next line died with `NameError: uninitialized constant
  RubyLLM::Protocol`. The pin is now `>= 2.0.0.pre`, so 1.x users get a clear
  message pointing at per-call `DataRedactor.redact`, and a missing `Protocol`
  constant raises the same fail-fast error as a missing `Protocol#render`.
  Redaction was never affected — the integration failed loudly at `install!`
  rather than leaking — but it worked on no released `ruby_llm` version.
- **Logger integration no longer raises `LoadError` on Ruby 4.0.** Ruby 4.0
  demoted `logger` from a default gem to a bundled one, so `require "logger"`
  only resolves when something declares it — and this gem declares no runtime
  dependencies. `integrations/logger.rb` now soft-requires it: anyone assigning
  the redacting formatter already holds a `::Logger`, so their own require
  defines the constant. Rails apps were never affected (activesupport declares
  `logger`); plain Ruby 4.0 apps hit it the moment they loaded the integration.
  The gem stays dependency-free. Found by the new `ruby-next` job on its first
  run. **If you use the Logger integration on Ruby 4.0 without Rails, add
  `gem "logger"` to your Gemfile** — Ruby 4.0 requires that of every caller,
  not just this gem.
- Gemspec description said "85 sensitive patterns" while the engine ships 89.
  The description no longer hardcodes a count, so it can't drift again.

## [0.17.0] - 2026-06-21

### Added
- **Transparent `ruby_llm` integration (opt-in monkeypatch).**
  `require "data_redactor/integrations/ruby_llm"` then
  `DataRedactor::Integrations::RubyLLM.install!` prepends a small patch onto
  `RubyLLM::Protocol#render`, so **every** outbound request is deep-redacted
  before it is posted — no per-call `.redact`. One hook covers all providers
  (Anthropic, OpenAI, Gemini, Bedrock, Responses) and scrubs the user prompt,
  system prompt, tool definitions, and any file/command-output that an agent fed
  back as a tool result (all inlined as strings in the payload). Forwards
  `only:`/`except:`/`placeholder:`; idempotent; fails fast at `install!` if an
  unsupported `ruby_llm` version is loaded or `Protocol#render` is missing.
  **Limitation:** base64 attachments (PDFs/images/audio) and URL-referenced
  files are not redacted — the secret bytes are encoded or remote, so patterns
  cannot see them. This is a monkeypatch on internal API and is version-pinned;
  the clean alternative remains per-call `DataRedactor.redact` before `chat.ask`.

## [0.16.0] - 2026-06-21

### Added
- **Opt-in `#redact` refinements.** `require "data_redactor/refinements"` then
  `using DataRedactor::Refinements` adds `#redact` to `String` (→
  `DataRedactor.redact`) and to `Hash`/`Array` (→ `DataRedactor.redact_deep`), e.g.
  `"email a@b.com".redact` and `chat.ask(user_input.redact)`. Refinements are
  lexically scoped, so they never pollute the core classes globally — apps that
  don't opt in are unaffected and there is no collision risk. Forwards
  `only:`/`except:`/`placeholder:`; never mutates the receiver.
  `DataRedactor.redact` remains the primary API.
- **Length-aware placeholder modes.** `placeholder: :length` replaces each match
  with `[REDACTED:N]` and `placeholder: :tagged_length` with `[REDACTED:TAGNAME:N]`,
  where `N` is the **byte length** of the redacted value. Readers can gauge what
  was there without seeing it. Both compose with `only:`/`except:` and are
  forwarded by `redact_deep`, `redact_json`, and the integrations. Additive —
  two new values for the existing `placeholder:` keyword; no behaviour changes.
- **CI: ASan/UBSan memory-safety gate.** New job builds the matcher engine
  standalone under `-fsanitize=address,undefined` and drives it over an
  adversarial corpus + seeded fuzz loop (catches the `OP_EOL`-class OOB read).
- **CI: throughput-trend history + PR comment.** New job records the C/pure-Ruby
  ratio over time (history in `actions/cache`, no gh-pages), posts a sticky PR
  comment comparing each run to the previous point, and fails on a >10% drop.

## [0.15.0] - 2026-06-17

### Changed
- **Overlap resolution is now longest-match-wins** (was earlier-index-wins). When
  two patterns match overlapping spans, the engine keeps the **longer** span;
  equal-length ties go to the lower pattern index (preserving prior behaviour for
  same-length matches). The previous "earliest pattern by index wins any region it
  can match" semantic was an accidental by-product of sequential per-pattern
  rewriting, and it could leave a secret **partly unredacted** — e.g.
  `AKIA…EXAMPLE` followed by 20 more alphanumeric bytes used to redact only the
  20-char access-key prefix and leak the trailing 20 bytes; it now redacts the full
  40-char secret. The public API (`redact`, `scan`) is unchanged; `scan` may report
  one longer match where it previously reported several shorter overlapping ones.
  Aligns with Onigmo/PCRE/RE2/Hyperscan semantics. Resolver only — no measurable
  throughput change (still ~2.4× over pure-Ruby on the 1 MB log).

### Added
- **CI throughput regression gate** (`throughput-gate` job). Runs
  `benchmark/ci_throughput_gate.rb`, which gates on the ratio of the C engine to
  a pure-Ruby gsub loop over the same patterns (the ratio cancels CI-runner
  speed variance, unlike absolute MB/s). Loose floor (1.5×; known result
  ~2.25×), informational throughput output, plus a correctness guard so an
  engine that redacts less cannot pass as "faster". Repo/CI only — not packaged.

## [0.14.1] - 2026-06-17

### Changed
- **Bounded the greedy tails of seven built-in token patterns** (`jwt`,
  `grafana_api_token`, `ssh_public_key`, `bearer_token`, `anthropic_api_key`,
  `openai_project_api_key`, `sendgrid_api_key`). Open-ended quantifiers (`+` and
  `{n,}`) are capped at the POSIX `RE_DUP_MAX` of 255 (`{n,255}`), matching the
  existing `hashicorp_vault_batch_token` precedent. A token is unusable once its
  front is redacted, so a bounded prefix is sufficient to neutralize it. This
  restores a finite `max_len` for these patterns (re-enabling the engine's
  literal back-up skip) and removes a theoretical O(N²) worst case where a
  crafted prefix plus a megabyte of matching characters forces a long greedy
  scan. Tokens longer than 255 characters are still neutralized — only a
  cryptographically-dead tail may remain.

### Added
- **Key-name-anchored secret redaction** (`:credentials`). A new pattern tier
  redacts a secret by the *name of the field it is assigned to*, for values with
  no distinctive shape of their own — the primary case being an `.env` file or
  config blob passed through the redactor. Anchored on the key words `password`,
  `passwd`, `pwd`, `secret`, `token`, `api_key`, `apikey`, `access_key`, and
  `client_secret` (case-insensitive), followed by `=` or `:` (dotenv and YAML
  styles), with quoted (`"..."`/`'...'`) or unquoted (≥6 chars) values. Only the
  **value** is redacted; the key is kept so logs stay greppable
  (`PASSWORD=[REDACTED]`). Compound key names match whether the secret word is a
  prefix or suffix segment (`POSTGRES_DB_PASSWORD=`, `PASSWORD_POSTGRES=`).
  Requires the assignment separator, so the word in prose ("reset your password")
  is not a false positive.
- `examples/` directory with runnable, copy-pasteable usage scripts for every
  feature (core redaction, scan/dry-run, custom patterns, deep/JSON traversal,
  and the Logger / Rack / Rails / LLM integrations). Repo-only — not packaged in
  the gem. Linked from the README.

## [0.13.0] - 2026-06-13

### Changed
- **Custom-pattern registration is now thread-safe.** `add_pattern`,
  `remove_pattern`, and `clear_custom_patterns!` are guarded by a mutex shared
  with the `redact`/`scan` custom-pattern loop, so patterns may be registered,
  removed, or cleared from any thread at any time — including at runtime from a
  request handler — without coordinating with in-flight redactions. The previous
  "register custom patterns at boot only" caveat is lifted. (The C extension now
  links `-lpthread` on glibc; no-op on musl and macOS where pthread is in libc.)
- **`redact` releases the GVL for large inputs.** The v19 engine's per-scan
  mutable state (NFA scratch and the lazy DFA cache) moved into per-thread
  storage, making the engine re-entrant. `redact` now releases the GVL
  (`rb_thread_call_without_gvl`) around the built-in scan for inputs above a few
  KB, so a large redaction on one thread no longer blocks other Ruby threads.
  Small inputs keep the GVL. No public API change; output is byte-for-byte
  identical (verified by a differential gate over ~6000 inputs). The per-thread
  DFA cache's allocation floor was tuned so this adds ~0.86 MB per scanning
  thread (down from a naive ~3.2 MB), with no throughput change. Per-thread scan
  state is freed at thread exit (via a `pthread_key` destructor), so processes
  that churn many short-lived scanning threads do not accumulate dead caches —
  RSS stays flat across thousands of threads.

## [0.11.0] - 2026-06-10

### Added
- **Claude / OpenAI LLM integrations** — two new soft-required adapters that
  scrub PII and secrets from LLM payloads before they leave the process and
  from responses before they're logged:
  - `DataRedactor::Integrations::Claude` — `.redact_messages` (handles the
    `messages` array plus a top-level `system:` prompt; String or
    array-of-content-block content) and `.redact_response` (Messages API
    `content` text blocks).
  - `DataRedactor::Integrations::OpenAI` — `.redact_messages` (Chat
    Completions `messages`, including a `system` message and array-of-parts
    content) and `.redact_response` (`choices[].message.content`).
  Both operate on plain Ruby Hashes/Arrays with String or Symbol keys (no
  runtime dependency on the `anthropic`/`openai` gems), return a deep copy
  (never mutate the caller's input), pass non-text content blocks through
  untouched, and forward `only:`/`except:`/`placeholder:` to
  `DataRedactor.redact`.

## [0.10.1] - 2026-06-10

### Fixed
- **musl/Alpine load failure** — the `hashicorp_vault_batch_token` pattern used a
  `{138,300}` interval whose upper bound exceeds POSIX `RE_DUP_MAX` (255). glibc
  accepts it, but musl's `regcomp` rejects it ("Invalid contents of {}"), so the
  native musl gem raised at load (`require "data_redactor"`) on Alpine. Capped the
  bound at 255; tokens are still neutralized (prefix + 251+ chars redacted).

## [0.10.0] - 2026-06-09

### Changed
- **Engine rewrite (v19 hybrid)** — `redact` and `scan` now run through a
  Thompson NFA → bytecode → lazy-DFA multi-pattern engine (v19) for all 88
  built-in patterns, replacing the previous per-pattern POSIX `regexec` loop.
  Custom patterns (`add_pattern`) continue to use the glibc path (hybrid split
  — required for correct UTF-8 multibyte character-class matching in user regex).
- Throughput on a 1 MB log: **~8.4× faster** than the previous C engine
  (0.87 i/s → 7.27 i/s); **2.25× faster** than pure-Ruby `gsub` (was 4×
  slower). Small per-call strings: 1.7–2.3× faster (was 3–4.6× slower).
- Overlap resolution: built-in matches are now resolved by an index-order
  greedy claim (`mm_resolve`) that reproduces today's sequential per-pattern
  rewrite semantics exactly. The one accepted divergence (rewrite-created
  boundary when two secrets abut with no separator) is documented in
  `TODO.md §1d` and pinned by `DIVERGENCE` specs.
- `rb_data_redactor_scan`: coordinate mapping (`repl_log` / `WORKING_TO_ORIG`)
  replaced by direct original-frame offset emission from the v19 engine; custom
  patterns use a lightweight offset-walk over the built-in event list.

### Fixed
- **Swiss AHV false-negative** — boundary-wrapped patterns with a
  start-anchored required literal now correctly set `max_back = 1` (not 0) so
  the literal-skip does not overshoot the boundary byte. `756.1234.5678.90`
  now matches as expected. (Pre-existing bug in the old engine, caught by
  going live.)

## [0.9.0] - 2026-05-22

### Added
- `DataRedactor.name_pattern(first, last, middle:)` — generates a POSIX ERE that matches a person's name across common written variations (case-insensitivity, First/Last order swaps, `Last, First`, initials, diacritics, and interchangeable space/hyphen separators). Returns a String ready to pass to `add_pattern`. The pattern is boundary-wrapped, so `"Mario"` matches as a word but not inside `"Mariolino"`. When `middle:` is given, both the no-middle and with-middle forms match.

## [0.8.0] - 2026-05-21

### Added
- `DataRedactor.redact_deep(data, only:, except:, placeholder:)` — recursively redacts every String value in a nested Hash/Array structure. Non-string scalars (Integer, Float, nil, Boolean) and Hash keys are passed through unchanged. Returns a deep copy; never mutates the input. Raises `ArgumentError` on circular references.
- `DataRedactor.redact_json(json_string, only:, except:, placeholder:)` — parses JSON, redacts via `redact_deep`, and returns valid JSON. Raises `JSON::ParserError` on invalid input.
- HashiCorp Vault service tokens (`hvs.` prefix, 90–120 chars) — pattern `hashicorp_vault_service_token`
- HashiCorp Vault batch tokens (`hvb.` prefix, 138–300 chars) — pattern `hashicorp_vault_batch_token`
- HashiCorp Terraform Cloud API tokens (`<14-char-id>.atlasv1.<token>`) — pattern `hashicorp_terraform_api_token`

All three HashiCorp patterns are tagged `:credentials` and do not require word-boundary wrapping (distinctive prefixes eliminate false positives).

## [0.7.2] - 2026-05-09

**Supersedes 0.7.1, which has been yanked from RubyGems.**

0.7.1 had a release pipeline bug: the source gem and the precompiled native
gems were published by two independent workflows, with no gating between
them. When the native-binary builds failed (`oxidize-rb/actions/cross-gem`
couldn't pull `rbsys/aarch64-linux:0.9.128` from Docker Hub), the source
gem still published — leaving users with release notes that promised
precompiled binaries that didn't exist on RubyGems. 0.7.2 ships the same
features as 0.7.1 plus the pipeline fix.

### Changed
- **Atomic release pipeline.** Source-gem publishing moved out of `ci.yml`
  and into `release-binaries.yml`, alongside the native-gem builds. The
  publish job now `needs: [build-source, build-native]`; if any native
  platform fails to build, **nothing publishes**. This guarantees the
  RubyGems release matches what the GitHub release notes promise.
- **Direct `rake-compiler-dock` invocation in CI** instead of the
  `oxidize-rb/actions/cross-gem` action. Same code path as `rake gem:all`
  locally and the existing PR-time smoke test in `ci.yml`. Uses
  `ghcr.io/rake-compiler/*` images (no Docker Hub rate limits).

### Fixed
- All 6 precompiled native gems now actually publish on release — the
  `aarch64-linux` variant in particular was previously failing.

### Documentation
- README installation section rewritten around the user's question
  ("what changes for me?"). Adds explicit Docker / Alpine guidance and a
  heads-up about `bundle lock --add-platform` for cross-platform deploys.

## [0.7.1] - 2026-05-09 [YANKED]

### Added
- **Precompiled native gems** for the most common platforms — installing
  `data_redactor` no longer requires a C toolchain on these targets:
  - `x86_64-linux`, `aarch64-linux` (glibc)
  - `x86_64-linux-musl`, `aarch64-linux-musl` (Alpine)
  - `x86_64-darwin`, `arm64-darwin` (macOS Intel + Apple Silicon)
  Each native gem ships compiled `.so` files for Ruby 3.1, 3.2, 3.3, and 3.4.
  Bundler/RubyGems automatically picks the right gem for the host; users on
  any other platform fall back to the source gem and compile as before.
- `rake gem:all` task — builds every native gem locally via `rake-compiler-dock`
  (requires Docker). Single command to regenerate the full release matrix.
- `.github/workflows/release-binaries.yml` — builds & publishes all native
  gems on every GitHub release. Also exposes `workflow_dispatch` so a
  maintainer can rebuild any past release without cutting a new tag.

### Changed
- CI test matrix now includes Ruby 3.4 in addition to 3.1, 3.2, 3.3.
- Gemspec: added `rake-compiler-dock` as a development dependency. Source-only
  gem size is unchanged — native gems strip `ext/` and the `extconf.rb`
  extension hook so they only carry the prebuilt `.so` files.

## [0.7.0] - 2026-05-08

### Added
- **Rails / Rack / Logger integrations** under `lib/data_redactor/integrations/`. Soft-required — none are loaded by default; the gem still has zero runtime dependencies in the gemspec.
  - `DataRedactor::Integrations::Logger` — drop-in `Logger::Formatter` that scrubs every emitted line, wraps an inner formatter (default `Logger::Formatter`), and preserves exception cause chains.
  - `DataRedactor::Integrations::Rails.filter(...)` — returns a `(key, value)` proc for `Rails.application.config.filter_parameters`. Mutates String values in place via `String#replace`.
  - `DataRedactor::Integrations::Rack` — middleware with selectable surfaces. `scrub:` accepts any subset of `[:body, :headers]` (default both). `:body` buffers the response and drops `Content-Length`; `:headers` scrubs sensitive response headers (`Set-Cookie`, `Authorization`, `X-Api-Key`, ...) and request headers in the env hash. Unknown surfaces raise `ArgumentError`.
- All three integrations forward `only:`, `except:`, `placeholder:` to `DataRedactor.redact`.

### Changed
- Gemspec: added `rack` as a development dependency. No new runtime dependencies.

## [0.6.1] - 2026-05-08

### Added
- Six new distinctive-prefix API key patterns under the `:credentials` tag, exposed via `DataRedactor.pattern_names`:
  - `anthropic_api_key` — `sk-ant-apiNN-...`
  - `openai_project_api_key` — `sk-proj-...`
  - `gitlab_pat` — `glpat-...`
  - `digitalocean_pat` — `dop_v1_...`
  - `databricks_api_token` — `dapi...`
  - `sentry_dsn` — `https://KEY@oNNN.ingest.sentry.io/PID` (also matches the legacy `KEY:SECRET@` form)

### Changed
- `NUM_PATTERNS` is now 85 (was 79). Built-in pattern indices in C have shifted accordingly; the public Ruby API and pattern names are stable.

## [0.6.0] - 2026-05-08

### Added
- **Per-pattern allow / deny via `only:` / `except:`.** Both kwargs now accept a mix of Symbols (tags) and Strings (pattern names from `DataRedactor.pattern_names`). They can be combined: `only: :contact, except: ["email"]` redacts every contact pattern except email. Mixed-list shapes like `only: [:credentials, "iban_de"]` also work. Precedence: `except:` always wins when the two overlap.
- `DataRedactor.pattern_names` — array of every known pattern name (built-ins + currently registered custom).
- `DataRedactor::BUILTIN_PATTERN_NAMES` and `DataRedactor::BUILTIN_PATTERN_TAG_BITS` constants (frozen) exposing the compiled-in pattern roster.
- `DataRedactor::UnknownPatternError` raised when a String passed to `only:`/`except:` does not match any known pattern.
- YARD docs deploy job in `.github/workflows/ci.yml` publishes `bundle exec yard doc` output to GitHub Pages on every push to `main`.

### Changed
- **C entry-point signatures.** `_redact(text, ph_mode, ph_str, enable_bits)` and `_scan(text, enable_bits)` now take a per-pattern enable bit array (built by the Ruby wrapper from `only:`/`except:`) instead of a tag bitmask. The public `DataRedactor.redact` / `.scan` API is fully backward compatible — only the underscore-prefixed C boundary changed. Single-pass: filtering happens in C, no second pass through `_scan`.
- `only:` and `except:` may now be combined (previously raised `ArgumentError` if both were passed).
- **Internal: C extension split into focused modules.** `ext/data_redactor/data_redactor.c` was a single ~1000-line file; it is now a 60-line entry point plus `patterns.{c,h}`, `placeholder.{c,h}`, `redact.{c,h}`, `scan.{c,h}`, `custom_patterns.{c,h}`, and `tags.h`. `extconf.rb` now globs every `.c` in the extension directory via `$srcs`, so adding a new module needs no Makefile edits.
- **YARD inline docs** — every public method on `DataRedactor` now has `@param`/`@return`/`@raise` annotations (100% coverage); `.yardopts` configures markdown rendering with the README as the front page.

### Documentation
- README: gem version / CI / license badges; new "Thread safety" section clarifying that `redact`/`scan` are thread-safe but `add_pattern`/`remove_pattern`/`clear_custom_patterns!` are not (register custom patterns once at boot).

## [0.5.0] - 2026-05-02

### Added
- `DataRedactor.scan(text, only:, except:)` — returns `{ redacted: String, matches: Array<Hash> }` where each match contains `:tag` (Symbol), `:name` (pattern name String), `:value` (matched text), `:start` (byte offset into original), `:length` (byte length). Accepts the same `only:`/`except:` tag filters as `redact`. Includes both built-in and custom pattern matches.
- `pattern_names[]` array in the C extension mapping each built-in pattern index to a stable snake_case name string (e.g. `"aws_access_key_id"`, `"email"`, `"iban_de"`).

## [0.4.0] - 2026-05-02

### Added
- `placeholder:` keyword argument on `DataRedactor.redact`.
  - Plain string (default `"[REDACTED]"`): `placeholder: "***"`
  - Tagged: `placeholder: :tagged` → `[REDACTED:CONTACT]`, `[REDACTED:CREDENTIALS]`, etc.
  - Deterministic hash: `placeholder: :hash` → `[CONTACT_a3f9]` (4-hex djb2 suffix, same value always produces the same token — useful for correlating redactions across log lines).
- `PH_MODE_PLAIN`, `PH_MODE_TAGGED`, `PH_MODE_HASH` integer constants exposed from C.
- `DataRedactor::PLACEHOLDER_DEFAULT` constant (`"[REDACTED]"`).

### Changed
- `DataRedactor._redact` now takes 4 arguments: `(text, mask, ph_mode, ph_str)`. The public `DataRedactor.redact` API is fully backward compatible.

## [0.3.0] - 2026-05-02

### Added
- User-supplied custom patterns via `DataRedactor.add_pattern(name:, regex:, tag: :custom, boundary: false)`.
- `DataRedactor.remove_pattern(name)` — remove a named custom pattern (returns `true`/`false`).
- `DataRedactor.custom_patterns` — list all registered custom patterns as an array of hashes.
- `DataRedactor.clear_custom_patterns!` — remove all custom patterns (useful in test suites).
- New `:custom` tag and `TAG_CUSTOM` bitmask constant for custom patterns. Works with `only:`/`except:`.
- `DataRedactor::InvalidPatternError` raised when a pattern fails `regcomp` or uses unsupported Ruby-only syntax (`\d`, `\s`, `\w`, `\b`, lookaround, non-greedy quantifiers, named groups).
- Capture groups rejected at registration when `boundary: true` (group indices would shift).
- Name collisions replace the existing pattern (the old compiled `regex_t` is freed).

## [0.2.0] - 2026-05-02

### Added
- Tag system: every pattern now belongs to one of 8 tags (`:credentials`, `:financial`, `:tax_id`, `:national_id`, `:contact`, `:network`, `:travel`, `:other`).
- `DataRedactor.redact(text, only: [...])` to redact only patterns in the given tags.
- `DataRedactor.redact(text, except: [...])` to redact every tag except the given ones.
- `DataRedactor.tags` returning the list of supported tags.
- `DataRedactor::TAGS` constant mapping tag symbols to bitmask values, plus `TAG_*` integer constants exposed from C for advanced use.
- `DataRedactor::UnknownTagError` raised when an unknown tag symbol is passed.

### Changed
- The C-level entry point is now `DataRedactor._redact(text, mask)` (two-arg, mask is an integer bitmask). The public API is the Ruby wrapper `DataRedactor.redact`, which remains backward compatible: `redact(text)` with no keyword arguments runs every pattern exactly as before.

## [0.1.0] - 2026-05-02

### Added
- Initial release.
- C extension (`ext/data_redactor/data_redactor.c`) using POSIX `regex.h` for high-throughput scanning.
- 79 redaction patterns across cloud secrets, API keys, IBANs, national IDs, and PII for 15+ countries.
- Patterns ordered most-specific to most-generic to prevent shorter patterns from consuming parts of longer matches.
- Boundary-wrapping mechanism for generic digit/alphanum sequences so they only match at word boundaries.
- `DataRedactor.redact(text)` module function returning the input with every match replaced by `[REDACTED]`.
- RSpec suite with one example per pattern.

[Unreleased]: https://github.com/danielefrisanco/data_redactor/compare/v0.18.4...HEAD
[0.18.4]: https://github.com/danielefrisanco/data_redactor/compare/v0.18.3...v0.18.4
[0.18.3]: https://github.com/danielefrisanco/data_redactor/compare/v0.18.2...v0.18.3
[0.18.2]: https://github.com/danielefrisanco/data_redactor/compare/v0.18.1...v0.18.2
[0.18.1]: https://github.com/danielefrisanco/data_redactor/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.14.1...v0.15.0
[0.14.1]: https://github.com/danielefrisanco/data_redactor/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.11.0...v0.13.0
[0.11.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.10.1...v0.11.0
[0.10.1]: https://github.com/danielefrisanco/data_redactor/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.7.2...v0.8.0
[0.7.2]: https://github.com/danielefrisanco/data_redactor/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/danielefrisanco/data_redactor/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/danielefrisanco/data_redactor/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.5.0...v0.6.0
[0.2.0]: https://github.com/danielefrisanco/data_redactor/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/danielefrisanco/data_redactor/releases/tag/v0.1.0
