# frozen_string_literal: true

# Reference results for the chunked path: the C engine run on the whole input
# in one call, which no window boundary can affect.
module ChunkingHelpers
  def whole_text_redact(text)
    DataRedactor._redact(text, DataRedactor::PH_MODE_PLAIN, "[REDACTED]",
                         DataRedactor.send(:build_enable_bits, nil, nil))
  end

  def whole_text_scan(text)
    result = DataRedactor._scan(text, DataRedactor.send(:build_enable_bits, nil, nil))
    result[:matches].each { |m| m[:tag] = m[:tag].to_s.downcase.to_sym }
    result
  end

  # +n+ bytes that match no pattern. With +spaces: false+ there is no
  # whitespace, so a window's commit limit lands exactly CHUNK_OVERLAP bytes
  # before its end.
  def neutral_filler(n, spaces: true)
    unit = spaces ? "ab cd ef " : "ab,cd,ef,"
    (unit * (n / unit.bytesize + 1)).byteslice(0, n)
  end

  # A +total+-byte text of neutral filler with the block's i-th token starting
  # at byte +starts[i]+.
  def plant_tokens(starts, total:, spaces: true)
    text = +""
    starts.each_with_index do |start, i|
      text << neutral_filler(start - text.bytesize, spaces: spaces) << yield(i)
    end
    text << neutral_filler(total - text.bytesize, spaces: spaces)
  end

  # Seconds the fastest of 5 redact calls takes, after one to warm up. Best-of-5
  # so a single scheduler hiccup can't fail a timing spec.
  def best_redact_time(text)
    DataRedactor.redact(text)
    Array.new(5) do
      t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      DataRedactor.redact(text)
      Process.clock_gettime(Process::CLOCK_MONOTONIC) - t
    end.min
  end
end
