# frozen_string_literal: true

# Cost of custom patterns (add_pattern): redact and scan with 0, 1 and 10 of
# them registered. Run from the repo root after `rake compile`:
#
#   ruby benchmark/custom_patterns.rb
#
# To compare with another build of the gem, point LIB at its lib directory:
#
#   LIB=/path/to/other/lib ruby benchmark/custom_patterns.rb
#
# Prints CPU time, not wall-clock, so other work on the machine counts less, and
# the best of ROUNDS runs per case, which is steadier than a mean when the
# difference being looked for is a few percent.

require File.join(File.expand_path(ENV.fetch("LIB", File.join(__dir__, "../lib"))), "data_redactor")
require_relative "support/corpus"

ROUNDS = Integer(ENV.fetch("ROUNDS", "7"))

# The first pattern matches once per log line; the others never match.
PATTERNS = [
  { name: "order_id", regex: "ORD-[0-9]{4}-[0-9]{6}" },
  *(1..9).map { |i| { name: "code_#{i}", regex: "K#{i}[A-Z]{3}[0-9]{5}", boundary: i.odd? } }
].freeze

line = "#{Corpus.log_line} order=ORD-2026-000123"
log  = "#{line}\n" * (256 * 1024 / line.bytesize)
# No built-in and no custom match: the cost of looking, without any rewriting.
plain = "the quick brown fox jumps over the lazy dog, again and again\n" * 4_300

def best_time(iterations)
  Array.new(ROUNDS) do
    started = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
    iterations.times { yield }
    (Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID) - started) / iterations
  end.min
end

[0, 1, 10].each do |count|
  DataRedactor.clear_custom_patterns!
  PATTERNS.first(count).each { |pattern| DataRedactor.add_pattern(**pattern) }

  { "log line" => [line, 2_000], "256 KB log" => [log, 1], "256 KB plain" => [plain, 1] }.each do |label, (text, n)|
    redact = best_time(n) { DataRedactor.redact(text) }
    scan   = best_time(n) { DataRedactor.scan(text) }
    puts format("%2d custom  %-12s  redact %10.2f us  scan %10.2f us", count, label, redact * 1e6, scan * 1e6)
  end
end
