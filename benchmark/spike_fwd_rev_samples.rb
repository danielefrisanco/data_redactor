# frozen_string_literal: true

# TASK-005 spike helper: records every input passed to the `redacted?` spec
# helper while spec/patterns_spec.rb runs, so the C differential harness
# (benchmark/spike_fwd_rev.c) can fuzz with real positive samples for every
# built-in pattern. Interpolated samples ("key=#{key} end") are captured as
# built, which a static scan of the spec source would miss.
#
# Run from the repo root (after `bundle exec rake compile`):
#
#   SPIKE_SAMPLES_OUT=/tmp/samples.bin \
#     bundle exec rspec spec/patterns_spec.rb -r ./benchmark/spike_fwd_rev_samples.rb
#
# Output format: for each sample, a little-endian u32 byte length, then the bytes.

module SpikeSampleRecorder
  SAMPLES = []

  def redacted?(input, sensitive)
    SAMPLES << input.b
    super
  end
end

RedactionHelpers.prepend(SpikeSampleRecorder)

at_exit do
  path = ENV.fetch("SPIKE_SAMPLES_OUT")
  File.open(path, "wb") do |f|
    SpikeSampleRecorder::SAMPLES.uniq.each { |s| f.write([s.bytesize].pack("V"), s) }
  end
  warn "spike: wrote #{SpikeSampleRecorder::SAMPLES.uniq.size} samples to #{path}"
end
