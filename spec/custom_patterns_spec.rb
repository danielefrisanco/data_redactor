RSpec.describe DataRedactor do
  describe "custom patterns" do
    before(:each) { DataRedactor.clear_custom_patterns! }
    after(:each)  { DataRedactor.clear_custom_patterns! }

    describe ".add_pattern / .redact" do
      it "redacts text matching a simple custom pattern" do
        DataRedactor.add_pattern(name: "emp_id", regex: "EMP-[0-9]{6}")
        result = DataRedactor.redact("id EMP-123456 ok")
        expect(result).to include("[REDACTED]")
        expect(result).not_to include("EMP-123456")
      end

      it "accepts a Regexp and uses its source" do
        DataRedactor.add_pattern(name: "emp_id", regex: /EMP-[0-9]{6}/)
        expect(DataRedactor.redact("id EMP-999999 ok")).to include("[REDACTED]")
      end

      it "replaces an existing pattern with the same name" do
        DataRedactor.add_pattern(name: "emp_id", regex: "EMP-[0-9]{6}")
        DataRedactor.add_pattern(name: "emp_id", regex: "EMP-[0-9]{4}")
        expect(DataRedactor.custom_patterns.count { |p| p[:name] == "emp_id" }).to eq(1)
        expect(DataRedactor.redact("id EMP-1234 ok")).to include("[REDACTED]")
      end

      it "runs custom pattern only when :custom tag is included" do
        DataRedactor.add_pattern(name: "emp_id", regex: "EMP-[0-9]{6}")
        expect(DataRedactor.redact("EMP-123456", only: [:custom])).to include("[REDACTED]")
        expect(DataRedactor.redact("EMP-123456", except: [:custom])).to include("EMP-123456")
      end

      it "supports boundary: true to avoid matching inside longer alphanumeric tokens" do
        DataRedactor.add_pattern(name: "emp_code", regex: "EMP[0-9]{4}", boundary: true)
        # standalone token → redacted
        expect(DataRedactor.redact("code EMP1234 ok", only: [:custom])).to include("[REDACTED]")
        # embedded inside a longer alphanumeric token → NOT redacted
        expect(DataRedactor.redact("XEMP1234Y", only: [:custom])).to include("XEMP1234Y")
      end

      it "matches custom patterns on both sides of an embedded NUL" do
        DataRedactor.add_pattern(name: "emp_id", regex: "EMP-[0-9]{6}")
        input = "a EMP-123456\0b EMP-654321\0\0AKIAIOSFODNN7EXAMPLE end"
        expect(DataRedactor.redact(input)).to eq("a [REDACTED]\0b [REDACTED]\0\0[REDACTED] end")
      end

      it "treats an embedded NUL as a boundary for boundary: true" do
        DataRedactor.add_pattern(name: "emp_code", regex: "EMP[0-9]{4}", boundary: true)
        expect(DataRedactor.redact("x\0EMP1234\0y", only: [:custom])).to eq("x\0[REDACTED]\0y")
      end

      it "supports a built-in tag other than :custom" do
        DataRedactor.add_pattern(name: "internal_key", regex: "INT-[A-Z]{3}", tag: :credentials)
        pattern = DataRedactor.custom_patterns.find { |p| p[:name] == "internal_key" }
        expect(pattern[:tag]).to eq(:credentials)
        expect(DataRedactor.redact("INT-ABC", only: [:credentials])).to include("[REDACTED]")
        expect(DataRedactor.redact("INT-ABC", only: [:custom])).to include("INT-ABC")
      end
    end

    # The search skips ahead to the text a pattern starts with, if that text is fixed.
    describe "a pattern whose first characters are optional, repeated or one of several" do
      [
        ["emp1", "emp1"], ["e?mp1", "mp1"], ["e*mp1", "mp1"], ["e{0,1}mp1", "mp1"], ["e+mp1", "eeeemp1"],
        ["(emp)?x1", "x1"], ["((emp)*)x1", "x1"], ["(emp|x)1", "x1"], ["((em|x)p)1", "xp1"], ["emp|x1", "x1"],
        ["(emp1)+", "emp1emp1"], ["\\.e1", ".e1"], ["é?mp1", "mp1"], ["é1", "é1"], ["[e]mp1", "emp1"]
      ].each do |regex, token|
        it "finds #{token} with #{regex}" do
          boundaries = ["(^|[^0-9A-Za-z])(#{regex})([^0-9A-Za-z]|$)", "(^|[^a-z])#{regex.include?("|") ? "(#{regex})" : regex}([^a-z]|$)"]
          [regex, *boundaries].each do |source|
            DataRedactor.add_pattern(name: "p", regex: source)
            expect(DataRedactor.redact("a #{token} b")).not_to include(token), source
            expect(DataRedactor.redact(token)).to eq("[REDACTED]"), source
          end
          next if regex.include?("(")

          DataRedactor.add_pattern(name: "p", regex: regex, boundary: true)
          expect(DataRedactor.redact("a #{token} b,#{token}")).to eq("a [REDACTED] b,[REDACTED]")
        end
      end
    end

    # Without a boundary these can start at every character, and each try reads the
    # whole run. With one they can only start at its beginning, so the search must
    # not try the rest.
    describe "speed on a long run of letters or digits" do
      def cpu_time(regex, text, boundary:, only: [:custom])
        DataRedactor.add_pattern(name: "p", regex: regex, boundary: boundary)
        Array.new(3) do
          started = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
          DataRedactor.redact(text, only: only)
          Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID) - started
        end.min
      end

      { "[a-z]+x" => "a", "[a-z0-9.]+@corp\\.com" => "a1", "K1[A-Z0-9]*x" => "K1" }.each do |regex, unit|
        it "is with boundary: true a fraction of the time without it for #{regex}" do
          text = unit * (4_000 / unit.size)
          expect(cpu_time(regex, text, boundary: true)).to be < cpu_time(regex, text, boundary: false) / 5
        end
      end

      it "doesn't search the middle of what a built-in pattern matched" do
        text = "https://user:#{"a" * 8_000}@host.com"
        slow = cpu_time("[a-z]+x", text, boundary: false)
        expect(cpu_time("[a-z]+x", text, boundary: false, only: [:custom, "uri_with_password"])).to be < slow / 5
      end

      it "doesn't search the middle of what an earlier custom pattern matched" do
        text = "id=#{"a" * 8_000}"
        slow = cpu_time("[a-z]+x", text, boundary: false)
        DataRedactor.add_pattern(name: "a", regex: "id=[a-z]+")
        DataRedactor.remove_pattern("p")
        expect(cpu_time("[a-z]+x", text, boundary: false)).to be < slow / 5
      end
    end

    describe "tokens of one to three characters" do
      aws = "AKIAIOSFODNN7EXAMPLE"
      [
        ["x", false, "axb", "a[REDACTED]b"],
        ["x", false, "10.0.0.1x", "[REDACTED][REDACTED]"],
        ["[0-9]", true, "7", "[REDACTED]"],
        ["[0-9]", true, "a 7 b 8", "a [REDACTED] b [REDACTED]"],
        ["[0-9]", true, "#{aws}7", "[REDACTED][REDACTED]"],
        ["[0-9]", true, "a7 77 7b", "a7 77 7b"],
        ["[0-9]{2}", true, "pin=42;", "pin=[REDACTED];"],
        ["[A-Z][0-9]{2}", true, "A12#{aws}B34", "[REDACTED][REDACTED][REDACTED]"],
        ["[A-Z][0-9]{2}", true, "A123 XA12", "A123 XA12"]
      ].each do |regex, boundary, text, redacted|
        it "redacts #{text.inspect} with #{regex}#{" and boundary: true" if boundary} to #{redacted.inspect}" do
          DataRedactor.add_pattern(name: "short", regex: regex, boundary: boundary)
          expect(DataRedactor.redact(text)).to eq(redacted)
          expect(DataRedactor.scan(text)[:redacted]).to eq(redacted)
        end
      end
    end

    # Custom matches are found on the original text and merged with the built-in
    # ones, so neither can leave the other's end in the clear.
    describe "overlap with built-in matches" do
      let(:aws) { "AKIAIOSFODNN7EXAMPLE" }

      def spans(text, **opts)
        result = DataRedactor.scan(text, **opts)
        result[:matches].each do |m|
          expect(text.byteslice(m[:start], m[:length])).to eq(m[:value])
        end
        result[:matches].map { |m| [m[:name], m[:tag], m[:value]] }
      end

      it "redacts a token whose first character was the boundary of the match before it" do
        DataRedactor.add_pattern(name: "number", regex: "[0-9]{4}([^0-9]|$)")
        DataRedactor.add_pattern(name: "word", regex: "[^ ]{4,6}", boundary: true)
        expect(DataRedactor.redact("a 1,1234;-foo=k= x")).to eq("a [REDACTED][REDACTED] x")
      end

      # Only the ends of a match this long are searched.
      [100, 500, 2_000, 30_000].each do |size|
        it "leaves no part of a token at either end of a match of #{size} characters" do
          DataRedactor.add_pattern(name: "before", regex: "key-[0-9]+ https://user")
          DataRedactor.add_pattern(name: "after", regex: "a{50}@host[.]com/id-[0-9]+")
          DataRedactor.add_pattern(name: "touching", regex: "emp[0-9]{4}", boundary: true)
          url = "https://user:#{"a" * size}@host.com"
          expect(DataRedactor.redact("a key-12 #{url}/id-1234 b")).to eq("a [REDACTED] b")
          expect(DataRedactor.redact("a emp1234#{url}emp1234 b")).not_to include("emp", "1234")
        end
      end

      { "/" => "/", "+" => "+", "nothing" => "", "=" => "=", "-" => "-", "a space" => " " }.each do |label, joiner|
        it "leaves no part of a custom token joined to a run of 1 to 300 characters by #{label}" do
          DataRedactor.add_pattern(name: "my_token", regex: "MYTOKEN-[g-z]{12}")
          token = "MYTOKEN-ghijklmnopqr"
          (1..300).each do |n|
            text = "/#{'aB3' * 100}".byteslice(0, n + 1) + "#{joiner}#{token} end"
            from = n + 1 + joiner.bytesize
            result = DataRedactor.scan(text)
            hidden = result[:matches].any? { |m| m[:start] <= from && m[:start] + m[:length] >= from + token.bytesize }
            expect(hidden).to be(true), "#{n} chars: #{result[:redacted]}"
            expect(DataRedactor.redact(text)).to eq(result[:redacted])
            expect(result[:redacted]).to end_with("[REDACTED] end")
          end
        end
      end

      it "merges a custom match that starts inside a built-in one, named after the built-in" do
        DataRedactor.add_pattern(name: "suffix", regex: "EXAMPLE-suffix-[0-9]+")
        text = "key #{aws}-suffix-12345 end"
        expect(DataRedactor.redact(text)).to eq("key [REDACTED] end")
        expect(DataRedactor.redact(text, placeholder: :tagged)).to eq("key [REDACTED:CREDENTIALS] end")
        expect(spans(text)).to eq([["aws_access_key_id", :credentials, "#{aws}-suffix-12345"]])
      end

      it "merges a built-in match that starts inside a custom one, named after the custom" do
        DataRedactor.add_pattern(name: "ref", regex: "ref:AKIA[A-Z]{4}")
        text = "x ref:#{aws} end"
        expect(DataRedactor.redact(text)).to eq("x [REDACTED] end")
        expect(DataRedactor.redact(text, placeholder: :tagged)).to eq("x [REDACTED:CUSTOM] end")
        expect(spans(text)).to eq([["ref", :custom, "ref:#{aws}"]])
      end

      it "reports the original text of a custom match containing a built-in one, once" do
        DataRedactor.add_pattern(name: "user", regex: "user:[^;]+", tag: :contact)
        text = "id=user:john@example.com;x"
        expect(DataRedactor.redact(text)).to eq("id=[REDACTED];x")
        expect(spans(text)).to eq([["user", :contact, "user:john@example.com"]])
      end

      it "names the merged match after the longest match at its start" do
        DataRedactor.add_pattern(name: "long_key", regex: "AKIA[0-9A-Z]{16}-suffix")
        expect(spans("#{aws}-suffix")).to eq([["long_key", :custom, "#{aws}-suffix"]])
      end

      it "compares single matches for the name, not already merged ones" do
        # one (5 bytes) grows to 9 through two; three (7 bytes) is still the
        # longest single match at the start.
        DataRedactor.add_pattern(name: "one", regex: "QQ-aa")
        DataRedactor.add_pattern(name: "two", regex: "aa-bbb")
        DataRedactor.add_pattern(name: "three", regex: "QQ-aa-b")
        expect(spans("QQ-aa-bbb")).to eq([["three", :custom, "QQ-aa-bbb"]])
      end

      it "keeps the built-in name when both match exactly the same text" do
        DataRedactor.add_pattern(name: "my_email", regex: "[a-z]+@example[.]com")
        expect(spans("mail john@example.com x")).to eq([["email", :contact, "john@example.com"]])
      end

      it "names the match after the custom pattern when the built-in is filtered out" do
        DataRedactor.add_pattern(name: "my_email", regex: "[a-z]+@example[.]com")
        expect(spans("mail john@example.com x", only: [:custom])).to eq([["my_email", :custom, "john@example.com"]])
      end

      it "merges two overlapping custom matches" do
        DataRedactor.add_pattern(name: "left", regex: "LL-[a-z]{4}")
        DataRedactor.add_pattern(name: "right", regex: "[a-z]{2}-RR[0-9]{3}")
        expect(DataRedactor.redact("x LL-abcd-RR123 y")).to eq("x [REDACTED] y")
        expect(spans("x LL-abcd-RR123 y")).to eq([["left", :custom, "LL-abcd-RR123"]])
      end

      it "never matches a custom pattern against the placeholder" do
        DataRedactor.add_pattern(name: "caps", regex: "[A-Z]{8}")
        text = "mail john@example.com ABCDEFGH"
        expect(DataRedactor.redact(text)).to eq("mail [REDACTED] [REDACTED]")
        expect(spans(text)).to eq([["email", :contact, "john@example.com"], ["caps", :custom, "ABCDEFGH"]])
      end

      it "hashes and measures the original text of a merged match" do
        DataRedactor.add_pattern(name: "suffix", regex: "EXAMPLE-suffix-[0-9]+")
        text = "#{aws}-suffix-12345"
        expect(DataRedactor.redact(text, placeholder: :length)).to eq("[REDACTED:#{text.bytesize}]")
        expect(DataRedactor.redact(text, placeholder: :tagged_length))
          .to eq("[REDACTED:CREDENTIALS:#{text.bytesize}]")
        expect(DataRedactor.redact(text, placeholder: :hash))
          .not_to eq(DataRedactor.redact("#{aws}-suffix-12346", placeholder: :hash))
      end

      # A redacted neighbour counts as a word boundary, so a boundary: true token
      # joined to one with no separator is still found.
      describe "a boundary: true token directly joined to a match" do
        before { DataRedactor.add_pattern(name: "emp", regex: "emp[0-9]{4}", boundary: true) }

        it "is redacted after a built-in match" do
          expect(spans("#{aws}emp1234 end")).to eq([["aws_access_key_id", :credentials, aws], ["emp", :custom, "emp1234"]])
          expect(DataRedactor.redact("#{aws}emp1234 end")).to eq("[REDACTED][REDACTED] end")
        end

        it "is redacted before a built-in match" do
          expect(DataRedactor.redact("a emp1234#{aws}")).to eq("a [REDACTED][REDACTED]")
        end

        it "is redacted between two built-in matches" do
          github = "ghp_#{'aB3d' * 9}"
          expect(DataRedactor.redact("#{aws}emp1234#{github}")).to eq("[REDACTED]" * 3)
        end

        it "is redacted around an embedded NUL" do
          expect(DataRedactor.redact("#{aws}emp1234\0emp5678#{aws}")).to eq("[REDACTED][REDACTED]\0[REDACTED][REDACTED]")
        end

        it "is redacted after a match of a custom pattern registered earlier" do
          DataRedactor.clear_custom_patterns!
          DataRedactor.add_pattern(name: "ord", regex: "ORD-[0-9]{2}x")
          DataRedactor.add_pattern(name: "emp", regex: "emp[0-9]{4}", boundary: true)
          expect(spans("ORD-12xemp1234 end")).to eq([["ord", :custom, "ORD-12x"], ["emp", :custom, "emp1234"]])
        end

        it "is still left alone inside a longer word" do
          expect(DataRedactor.redact("#{aws}emp12345 end")).to eq("[REDACTED]emp12345 end")
          expect(DataRedactor.redact("xemp1234 #{aws}")).to eq("xemp1234 [REDACTED]")
        end
      end

      # Found on the original text alone, one match can use up the start of the next,
      # and a pattern can be put off by a character that is about to be redacted.
      describe "a match only visible once its neighbour is redacted" do
        aws = "AKIAIOSFODNN7EXAMPLE"
        [
          ["starts in what an overlapping match used up", "[0-9]+ [0-9]{4}", false, "host 10.0.0.1 4111 2222 end", "host [REDACTED] end"],
          ["starts in what a match around a built-in one used up", "[a-z0-9]+ [0-9]{4}", false, "to a@b.co 1234 5678 end", "to [REDACTED] end"],
          ["needs another alternative", "co [0-9]{2}[.]|[0-9]{2}[.][0-9]{2}[.]", false, "a@b.co 11.22.", "[REDACTED]"],
          ["follows a match ending with the built-in one", ".[. ]+[0-9]*", false, "10.0.0.1 EM", "[REDACTED][REDACTED]EM"],
          ["precedes a match starting with the built-in one", "[^a-z]", true, "[__#{aws}44a@b.co", "[REDACTED][REDACTED]"],
          ["starts with punctuation", "#[0-9]{4}", true, "a@b.co#1234 end", "[REDACTED][REDACTED] end"],
          ["ends with punctuation", "[0-9]{4};", true, "id 1234;#{aws}", "id [REDACTED][REDACTED]"],
          ["checks the character before it", "[^0-9A-Za-z]emp[0-9]+", false, "#{aws}emp1234 end", "[REDACTED][REDACTED] end"],
          ["checks the character after it", "[0-9]{4}[^0-9]", false, "emp1234#{aws}", "emp[REDACTED]"],
          ["checks for a word edge", "\\<emp[0-9]+", false, "#{aws}emp1234 end", "[REDACTED][REDACTED] end"],
          ["is a person's name", DataRedactor.name_pattern("Mario", "Rossi"), false, "#{aws}Mario Rossi, hi", "[REDACTED][REDACTED] hi"],
          ["may start with an accented character", "é*mp1", true, "#{aws}mp1 end", "[REDACTED][REDACTED] end"],
          ["is blocked only by its left boundary", "(^|[^A-Z])emp1([^0-9]|$)", false, "#{aws}emp1 end", "[REDACTED][REDACTED]end"],
          ["is blocked only by its right boundary", "(^|[^0-9])emp1([^A-Z]|$)", false, "an emp1#{aws}", "an[REDACTED][REDACTED]"],
          ["repeats its own boundary", "(^|[^A-Z])+emp1([^A-Z]|$)", false, "#{aws}emp1 end", "[REDACTED][REDACTED]end"]
        ].each do |label, regex, boundary, text, redacted|
          it "is redacted when it #{label}" do
            DataRedactor.add_pattern(name: "p", regex: regex, boundary: boundary)
            expect(DataRedactor.redact(text)).to eq(redacted)
            expect(DataRedactor.scan(text)[:redacted]).to eq(redacted)
          end
        end

        it "is redacted next to a custom match that made a built-in one longer" do
          DataRedactor.add_pattern(name: "pair", regex: "[0-9]+ [0-9]{4}")
          DataRedactor.add_pattern(name: "emp", regex: "emp[0-9]{4}", boundary: true)
          expect(DataRedactor.redact("ip 10.0.0.1 4111emp1234 end")).to eq("ip [REDACTED][REDACTED] end")
        end

        it "does not take a match for the start or end of the text" do
          DataRedactor.add_pattern(name: "first", regex: "^[0-9]{4}")
          DataRedactor.add_pattern(name: "last", regex: "[0-9]{4}$")
          expect(DataRedactor.redact("1234 5678#{aws}5678 4321")).to eq("[REDACTED] 5678[REDACTED]5678 [REDACTED]")
        end

        it "does not take a match for the start or end of the text when the pattern checks its neighbour" do
          github = "ghp_#{'aB3d' * 9}"
          DataRedactor.add_pattern(name: "first", regex: "^[^a-z]?[0-9]{4}")
          DataRedactor.add_pattern(name: "last", regex: "[0-9]{4}[^a-z]?$")
          expect(DataRedactor.redact("a@b.co5678 x")).to eq("[REDACTED]5678 x")
          expect(DataRedactor.redact("x 5678#{github}")).to eq("x 5678[REDACTED]")
        end
      end

      it "hides everything that redacting with one pattern after the other hides" do
        random = Random.new(9)
        patterns = [
          ["emp[0-9]{4}", true], ["#[0-9]{4}", true], ["[0-9]{4};", true], ["1 [0-9]{2}", true],
          ["[0-9]{4}|[.]1 [0-9]{4}", true], ["[0-9]+ [0-9]{4}", false], ["[0-9]{4}[^0-9]", false],
          ["[^0-9A-Za-z]emp[0-9]+", false], ["(^|[^a-z])[0-9]{4}", false], ["[[:punct:]][0-9]{4}", false],
          ["(^|[^0-9])[0-9]{2}([^0-9]|$)", false], ["[#;]?[0-9]{2}[.;]", false]
        ]
        pieces = [aws, "10.0.0.1", "a@b.co", "emp1234", "emp5", "1234", "4111", "11.22.", "11", "#1234", "x", "é"]
        joiners = ["", "", " ", " ", ".", ";", "#", "\0"]

        2_000.times do
          DataRedactor.clear_custom_patterns!
          chosen = patterns.sample(1 + random.rand(3), random: random)
          chosen.each_with_index { |(regex, boundary), i| DataRedactor.add_pattern(name: "p#{i}", regex: regex, boundary: boundary) }
          text = Array.new(2 + random.rand(6)) { pieces.sample(random: random) + joiners.sample(random: random) }.join

          names = chosen.each_index.map { |i| "p#{i}" }
          expected = bytes_hidden_in_steps(text, [{ except: names }, *names.map { |name| { only: [name] } }])
          hidden = DataRedactor.scan(text)[:matches].flat_map { |m| [*m[:start]...m[:start] + m[:length]] }
          expect(expected - hidden).to be_empty, "#{chosen} on #{text.inspect} gives #{DataRedactor.redact(text).inspect}"
        end
      end

      # Offsets in `text` that end up hidden when each step redacts the previous one's output.
      def bytes_hidden_in_steps(text, steps)
        offsets = [*0...text.bytesize]
        steps.each do |filter|
          result = DataRedactor.scan(text, **filter)
          result[:matches].sort_by { |m| -m[:start] }.each do |m|
            offsets[m[:start], m[:length]] = [nil] * "[REDACTED]".bytesize
          end
          text = result[:redacted]
        end
        [*0...offsets.compact.max.to_i.succ] - offsets
      end

      it "leaves the input string unchanged" do
        DataRedactor.add_pattern(name: "emp", regex: "emp[0-9]{4}", boundary: true)
        text = "#{aws}emp1234#{aws}\0emp1234 end".freeze
        copy = text.dup
        DataRedactor.redact(text)
        DataRedactor.scan(text)
        expect(text).to eq(copy)
      end

      it "matches accented characters next to a built-in match" do
        DataRedactor.add_pattern(name: "city", regex: "Citt[àa]-[0-9]+")
        text = "#{aws}Città-42 è"
        expect(DataRedactor.redact(text)).to eq("[REDACTED][REDACTED] è")
        expect(DataRedactor.redact(text).encoding).to eq(Encoding::UTF_8)
      end
    end

    # A pattern that can match nothing used to insert a placeholder at every
    # position and write past the end of the output buffer.
    describe "a pattern that can match the empty string" do
      before { DataRedactor.add_pattern(name: "maybe_x", regex: "x*") }

      it "redacts only the non-empty matches" do
        expect(DataRedactor.redact("aaxxa")).to eq("aa[REDACTED]a")
        expect(DataRedactor.scan("aaxxa")[:matches].map { |m| [m[:start], m[:value]] }).to eq([[2, "xx"]])
      end

      it "leaves text without a match alone, at any length" do
        [0, 1, 3, 24, 100, 5_000].each do |n|
          text = ("ab, " * n).byteslice(0, n)
          expect(DataRedactor.redact(text)).to eq(text)
          expect(DataRedactor.scan(text)).to eq(redacted: text, matches: [])
        end
      end
    end

    describe ".remove_pattern" do
      it "removes a named pattern and returns true" do
        DataRedactor.add_pattern(name: "emp_id", regex: "EMP-[0-9]{6}")
        expect(DataRedactor.remove_pattern("emp_id")).to be true
        expect(DataRedactor.redact("EMP-123456")).to include("EMP-123456")
      end

      it "returns false when name is not found" do
        expect(DataRedactor.remove_pattern("nonexistent")).to be false
      end
    end

    describe ".custom_patterns" do
      it "returns an array of hashes with name, source, tag, boundary" do
        DataRedactor.add_pattern(name: "emp_id", regex: "EMP-[0-9]{6}", boundary: true)
        patterns = DataRedactor.custom_patterns
        expect(patterns.length).to eq(1)
        p = patterns.first
        expect(p[:name]).to eq("emp_id")
        expect(p[:source]).to eq("EMP-[0-9]{6}")
        expect(p[:tag]).to eq(:custom)
        expect(p[:boundary]).to be true
      end

      it "returns empty array when no custom patterns" do
        expect(DataRedactor.custom_patterns).to eq([])
      end
    end

    describe ".clear_custom_patterns!" do
      it "removes all custom patterns" do
        DataRedactor.add_pattern(name: "a", regex: "AAA-[0-9]+")
        DataRedactor.add_pattern(name: "b", regex: "BBB-[0-9]+")
        DataRedactor.clear_custom_patterns!
        expect(DataRedactor.custom_patterns).to be_empty
      end
    end

    describe "engine scan-state invalidation across pattern-set changes" do
      # The v19 engine caches per-thread scan state (NFA scratch + lazy DFA),
      # keyed by pattern slot. add_pattern/remove_pattern/clear_custom_patterns!
      # bump a generation counter that drops and rebuilds that cache. This
      # exercises the drop-and-regrow path on the same thread (warm cache, then
      # mutate the pattern set, then redact again) and asserts the built-in
      # cache stays correct and custom patterns appear/disappear as expected.
      it "redacts correctly after add/remove churn between calls" do
        text = "email a@b.com and run EMP-123456 plus card 4111 1111 1111 1111"

        # Warm the cache on built-ins only.
        warm = DataRedactor.redact(text)
        expect(warm).not_to include("a@b.com")
        expect(warm).not_to include("4111 1111 1111 1111")
        expect(warm).to include("EMP-123456") # not a built-in yet

        # Add a custom -> generation bump -> cache dropped & rebuilt next call.
        DataRedactor.add_pattern(name: "emp", regex: "EMP-[0-9]{6}")
        after_add = DataRedactor.redact(text)
        expect(after_add).not_to include("EMP-123456")  # custom now fires
        expect(after_add).not_to include("a@b.com")      # built-ins still fire
        expect(after_add).not_to include("4111 1111 1111 1111")

        # Remove it -> generation bump -> custom gone, built-ins still correct.
        DataRedactor.remove_pattern("emp")
        after_remove = DataRedactor.redact(text)
        expect(after_remove).to eq(warm)
      end

      it "keeps two customs independent after a middle removal compacts slots" do
        # remove_pattern compacts the engine array, so slot p shifts to a
        # different pattern. The generation bump must invalidate the cache so the
        # shifted slot is not served from a stale DFA.
        DataRedactor.add_pattern(name: "x", regex: "XX-[0-9]{3}")
        DataRedactor.add_pattern(name: "y", regex: "YY-[0-9]{3}")
        DataRedactor.add_pattern(name: "z", regex: "ZZ-[0-9]{3}")
        DataRedactor.redact("XX-111 YY-222 ZZ-333") # warm all three slots

        DataRedactor.remove_pattern("y") # compacts: z shifts into y's old slot
        got = DataRedactor.redact("XX-111 YY-222 ZZ-333")
        expect(got).not_to include("XX-111")
        expect(got).to include("YY-222")       # removed
        expect(got).not_to include("ZZ-333")   # still matches despite slot shift
      end
    end

    describe "validation" do
      it "raises ArgumentError for an empty name" do
        expect { DataRedactor.add_pattern(name: "", regex: "EMP-[0-9]+") }
          .to raise_error(ArgumentError, /non-empty/)
      end

      it "raises ArgumentError for a non-String/Regexp regex" do
        expect { DataRedactor.add_pattern(name: "x", regex: 42) }
          .to raise_error(ArgumentError, /String or Regexp/)
      end

      it "raises InvalidPatternError for \\d (Ruby shorthand)" do
        expect { DataRedactor.add_pattern(name: "x", regex: "EMP-\\d{6}") }
          .to raise_error(DataRedactor::InvalidPatternError, /POSIX ERE/)
      end

      it "raises InvalidPatternError for \\b (word boundary)" do
        expect { DataRedactor.add_pattern(name: "x", regex: "\\bEMP\\b") }
          .to raise_error(DataRedactor::InvalidPatternError, /POSIX ERE/)
      end

      it "raises InvalidPatternError for lookahead" do
        expect { DataRedactor.add_pattern(name: "x", regex: "EMP(?=[0-9])") }
          .to raise_error(DataRedactor::InvalidPatternError, /POSIX ERE/)
      end

      it "raises InvalidPatternError for non-greedy quantifier" do
        expect { DataRedactor.add_pattern(name: "x", regex: "EMP-[0-9]+?") }
          .to raise_error(DataRedactor::InvalidPatternError, /POSIX ERE/)
      end

      it "raises InvalidPatternError for invalid POSIX ERE (regcomp rejects it)" do
        expect { DataRedactor.add_pattern(name: "x", regex: "[invalid") }
          .to raise_error(DataRedactor::InvalidPatternError)
      end

      it "raises InvalidPatternError for capture groups with boundary: true" do
        expect { DataRedactor.add_pattern(name: "x", regex: "(EMP)-[0-9]{6}", boundary: true) }
          .to raise_error(DataRedactor::InvalidPatternError, /capture groups/)
      end

      it "raises UnknownTagError for an invalid tag" do
        expect { DataRedactor.add_pattern(name: "x", regex: "EMP-[0-9]+", tag: :bogus) }
          .to raise_error(DataRedactor::UnknownTagError)
      end
    end

    describe "concurrent registration vs redaction" do
      # Functional guard for the custom-pattern mutex. The readers run with
      # custom patterns ENABLED (default redact/scan, no `only:`), so each call
      # iterates the shared custom array while the writer add/remove-churns it.
      #
      # Note on the GVL: this test uses a SMALL input (< the C-layer GVL-release
      # threshold), so redact keeps the GVL here and the custom-array access is
      # serialised. It guards the mutex against deadlock and asserts functional
      # correctness under churn. The large-input sibling test below crosses the
      # threshold so the built-in scan runs GVL-free in true parallel — that one
      # is the real race detector for the per-thread scan-state refactor. The
      # redacted built-ins and the always-present "stable" custom are invariant
      # to the churn, so their absence from the output is a stable assertion
      # regardless of interleaving.
      it "stays correct and crash-free while patterns churn from another thread" do
        # Keep a stable, always-present custom pattern so the reader loop has a
        # real entry to walk even between the writer's add/remove of "churn".
        DataRedactor.add_pattern(name: "stable", regex: "STABLE-[0-9]{4}")
        input = "email user@example.com card 4111 1111 1111 1111 id STABLE-7777"

        stop   = false
        errors = Queue.new

        writer = Thread.new do
          i = 0
          until stop
            DataRedactor.add_pattern(name: "churn#{i % 16}", regex: "ZZZ-[0-9]{4}")
            DataRedactor.remove_pattern("churn#{i % 16}")
            i += 1
          end
        rescue => e
          errors << e
        end

        readers = Array.new(8) do
          Thread.new do
            3_000.times do
              got = DataRedactor.redact(input)
              # Built-ins and the always-present "stable" custom must always fire,
              # regardless of how the churn interleaves.
              raise "email leaked: #{got.inspect}"  if got.include?("user@example.com")
              raise "card leaked: #{got.inspect}"   if got.include?("4111 1111 1111 1111")
              raise "stable leaked: #{got.inspect}" if got.include?("STABLE-7777")
              DataRedactor.scan(input)
            end
          rescue => e
            errors << e
          end
        end

        readers.each(&:join)
        stop = true
        writer.join

        raise errors.pop until errors.empty?
        expect(errors).to be_empty
      end

      # The real race detector for the per-thread scan-state refactor + GVL
      # release. The input is large enough that redact releases the GVL around
      # the built-in v19 pass, so N threads run mm_scan TRULY in parallel — each
      # mutating its own per-thread scan_state_t (NFA scratch + lazy DFA cache).
      # If any of that state were still shared, concurrent scans would corrupt
      # each other's matches or crash on a concurrent realloc. A writer churns
      # the custom registry at the same time (generation-counter invalidation
      # under contention). Correctness gate: every thread's output must equal the
      # single-threaded reference for the same input.
      it "scans large inputs in parallel (GVL released) without corruption" do
        # > the C GVL_RELEASE_THRESHOLD (4 KB) so the GVL is actually released.
        line  = "log email user#{rand(1000)}@example.com ip 10.0.#{rand(255)}.#{rand(255)} " \
                "card 4111 1111 1111 1111 ssn 123-45-6789 iban DE89370400440532013000\n"
        input = line * 200  # ~16 KB, many matches per scan
        reference = DataRedactor.redact(input)
        expect(reference).not_to include("@example.com")

        stop   = false
        errors = Queue.new

        writer = Thread.new do
          i = 0
          until stop
            DataRedactor.add_pattern(name: "churn#{i % 8}", regex: "QQQ-[0-9]{5}")
            DataRedactor.remove_pattern("churn#{i % 8}")
            i += 1
          end
        rescue => e
          errors << e
        end

        readers = Array.new(8) do
          Thread.new do
            200.times do
              got = DataRedactor.redact(input)
              raise "output diverged under parallel GVL-free scan" unless got == reference
            end
          rescue => e
            errors << e
          end
        end

        readers.each(&:join)
        stop = true
        writer.join

        raise errors.pop until errors.empty?
        expect(errors).to be_empty
      end

      # Exercises the pthread_key destructor that frees a thread's per-thread
      # scan state (NFA scratch + DFA cache) at thread exit. Each iteration
      # spawns a fresh thread that warms its own large per-thread cache, then
      # exits — firing the destructor. Many rounds must stay correct and
      # crash-free (a double-free or use-after-free in the destructor would
      # surface here). Memory reclamation itself is checked separately by an
      # RSS-stability bench, not asserted from Ruby.
      it "frees per-thread state across many short-lived threads" do
        input = ("log a@b.com ip 10.0.0.1 ssn 123-45-6789 " * 200) # > GVL threshold
        reference = DataRedactor.redact(input)
        errors = Queue.new

        50.times do
          t = Thread.new do
            5.times do
              raise "diverged" unless DataRedactor.redact(input) == reference
            end
          rescue => e
            errors << e
          end
          t.join # thread exits here -> destructor runs
        end

        raise errors.pop until errors.empty?
        expect(errors).to be_empty
      end

      # Per-CALL re-entrancy of the selective-merge cursors (digit run + IBAN
      # union passes). Those cursors used to live in the per-thread scan cache;
      # they now live in a stack-allocated scan_ctx_t, one set per mm_scan call.
      # This test stresses exactly that: each thread redacts a batch of DISTINCT,
      # digit/IBAN-dense inputs (every input has many adjacent digit runs and
      # several IBANs, the cases the cursors arbitrate), each compared to its OWN
      # single-threaded reference. If a cursor leaked across calls or across the
      # GVL-released parallel scans, an interleaving would carry one input's
      # cursor into another and the output would diverge from its reference.
      it "keeps selective-merge cursors call-private under parallel digit/IBAN load" do
        # Each input is > the 4 KB GVL threshold and packed with the merge-pass
        # cases: spaced + unspaced card-length runs, SSNs, and multiple IBANs.
        inputs = Array.new(12) do |k|
          line = "rec#{k} card 4111 1111 1111 1111 acct 5500005555555559 " \
                 "ssn 123-45-6789 iban DE89370400440532013000 " \
                 "iban2 GB29NWBK60161331926819 nums 1234 5678 9012 3456\n"
          line * 120 # ~12 KB each
        end
        references = inputs.map { |i| DataRedactor.redact(i) }
        references.each { |r| expect(r).not_to include("4111 1111 1111 1111") }

        errors = Queue.new
        readers = Array.new(8) do
          Thread.new do
            150.times do
              k = rand(inputs.length)
              got = DataRedactor.redact(inputs[k])
              raise "merge-cursor leak: input #{k} diverged" unless got == references[k]
            end
          rescue => e
            errors << e
          end
        end
        readers.each(&:join)

        raise errors.pop until errors.empty?
        expect(errors).to be_empty
      end
    end
  end
end
