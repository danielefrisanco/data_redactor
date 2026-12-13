RSpec.describe DataRedactor do
  describe "thread safety (GVL serialisation)" do
    # Phase 1 does not release the GVL during mm_scan, so concurrent redact/scan
    # calls are serialised by MRI. These specs verify that N threads running
    # distinct inputs in parallel each produce the same result as single-threaded
    # execution. If the engine had unguarded shared mutable state a race would
    # produce wrong output or a crash.
    N_THREADS = 8
    N_ITERS   = 50

    it "redact is safe under concurrent threads" do
      payloads = [
        ["token ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA end",
         "token [REDACTED] end"],
        ["key=AKIAIOSFODNN7EXAMPLE rest",
         "key=[REDACTED] rest"],
        ["iban: DE89370400440532013000 here",
         "iban: [REDACTED] here"],
        ["email test@example.com done",
         "email [REDACTED] done"],
        ["ip 192.168.1.1 ok",
         "ip [REDACTED] ok"],
        ["card 4111111111111111 end",
         "card [REDACTED] end"],
        ["ssn 123-45-6789 here",
         "ssn [REDACTED] here"],
        ["plain text no secrets",
         "plain text no secrets"],
      ]

      errors = []
      threads = payloads.map do |(input, expected)|
        Thread.new do
          N_ITERS.times do
            got = DataRedactor.redact(input)
            errors << "#{input.inspect}: expected #{expected.inspect}, got #{got.inspect}" unless got == expected
          end
        end
      end
      threads.each(&:join)
      expect(errors).to be_empty
    end

    it "scan is safe under concurrent threads" do
      payloads = [
        ["token ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA end", "github_classic_pat"],
        ["key=AKIAIOSFODNN7EXAMPLE rest",                      "aws_access_key_id"],
        ["iban: DE89370400440532013000 here",                  "iban_de"],
        ["email test@example.com done",                        "email"],
        ["ip 192.168.1.1 ok",                                  "ipv4"],
      ]

      errors = []
      threads = payloads.map do |(input, expected_name)|
        Thread.new do
          N_ITERS.times do
            result = DataRedactor.scan(input)
            names  = result[:matches].map { |m| m[:name] }
            errors << "#{input.inspect}: expected [#{expected_name}], got #{names.inspect}" unless names == [expected_name]
          end
        end
      end
      threads.each(&:join)
      expect(errors).to be_empty
    end
  end

  describe "custom-pattern mutex after a raise" do
    # A raise that escapes while the C mutex is held leaves it locked, and the
    # next call then blocks in pthread_mutex_lock holding the GVL: the whole VM
    # freezes, Timeout included. So each case runs in a child process that the
    # parent kills if it hasn't finished in time.
    CHILD_TIMEOUT = 15

    def run_child(script)
      lib = File.expand_path("../lib", __dir__)
      reader, writer = IO.pipe
      pid = Process.spawn(RbConfig.ruby, "-I", lib, "-e", script, out: writer, err: writer)
      writer.close
      output = Thread.new { reader.read }
      status = nil
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + CHILD_TIMEOUT
      until (status = Process.wait2(pid, Process::WNOHANG)&.last)
        if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
          Process.kill(:KILL, pid)
          Process.wait(pid)
          return [:timeout, output.value]
        end
        sleep 0.05
      end
      [status.success? ? :ok : :failed, output.value]
    end

    def raise_then_redact(call)
      <<~RUBY
        require "data_redactor"
        DataRedactor.add_pattern(name: "order_id", regex: "ORD-[0-9]{6}")
        bits = Array.new(DataRedactor::BUILTIN_PATTERN_NAMES.length, 1) + ["not an integer"]
        begin
          #{call}
          abort "expected a TypeError from the non-integer enable bit"
        rescue TypeError
        end
        print DataRedactor.redact("id ORD-123456 end")
      RUBY
    end

    it "redact still returns after _redact raised on a non-integer enable bit" do
      result, output = run_child(raise_then_redact(
        'DataRedactor._redact("ORD-123456", DataRedactor::PH_MODE_PLAIN, "[REDACTED]", bits)'))
      expect([result, output]).to eq([:ok, "id [REDACTED] end"])
    end

    it "redact still returns after _scan raised on a non-integer enable bit" do
      result, output = run_child(raise_then_redact('DataRedactor._scan("ORD-123456", bits)'))
      expect([result, output]).to eq([:ok, "id [REDACTED] end"])
    end
  end
end
