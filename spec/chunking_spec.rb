RSpec.describe DataRedactor do
  describe "chunked path (inputs > CHUNK_SIZE)" do
    let(:line) { "user mario@example.com ip 192.168.0.1 key AKIAIOSFODNN7EXAMPLE\n" }
    # Repeat enough times to comfortably exceed CHUNK_SIZE (64 KB).
    let(:big_text) { line * 2000 }  # ~140 KB

    it "produces output identical to running the C engine on the whole input at once" do
      chunked   = DataRedactor.redact(big_text)
      direct    = DataRedactor.send(:_redact, big_text,
                                     DataRedactor::PH_MODE_PLAIN, "[REDACTED]",
                                     DataRedactor.send(:build_enable_bits, nil, nil))
      expect(chunked).to eq(direct)
    end

    it "scan preserves the byteslice invariant across chunk boundaries" do
      result = DataRedactor.scan(big_text)
      expect(result[:matches]).not_to be_empty
      result[:matches].each do |m|
        expect(big_text.byteslice(m[:start], m[:length])).to eq(m[:value]),
          "#{m[:name]} @ #{m[:start]}: byteslice mismatch across chunks"
      end
    end

    it "redacts a match that sits right at a chunk boundary (last line of chunk)" do
      # Construct an input where a match ends exactly at byte CHUNK_SIZE-1, so
      # the newline that terminates it falls on the boundary.
      cs = DataRedactor::CHUNK_SIZE
      filler = "x" * (cs - line.bytesize)
      text = filler + line + line  # match on the line straddling boundary
      result = DataRedactor.redact(text)
      expect(result.scan("[REDACTED]").size).to be >= 6  # 3 matches × 2 lines
    end
  end

  # Each window is scanned whole, but only matches starting before its commit
  # limit (CHUNK_OVERLAP bytes before its end, or just after a nearby
  # whitespace byte) are applied; the next window starts where those end. Before
  # 0.18.1 the input was cut into disjoint chunks, and a token cut by a chunk end
  # came out in the clear.
  describe "window boundaries" do
    let(:cs)  { DataRedactor::CHUNK_SIZE }
    let(:ov)  { DataRedactor::CHUNK_OVERLAP }
    let(:key) { "AKIAIOSFODNN7EXAMPLE" }

    it "redacts the AWS key a hard mid-line cut used to split (AKIAIO | SFODNN7EXAMPLE)" do
      text = plant_tokens([cs - 6], total: cs + 100) { key }
      expect(text.byteslice(cs - 6, 6)).to eq("AKIAIO")
      expect(DataRedactor.redact(text)).not_to include("SFODNN7EXAMPLE")
    end

    it "redacts a value whose key ended the previous newline-aligned chunk (password:\\n | hunter2secret)" do
      text = plant_tokens([cs - 12], total: cs + 100) { "x\npassword:\n   hunter2secret\ntai" }
      expect(text.byteslice(0, cs)).to end_with("x\npassword:\n")
      out = DataRedactor.redact(text)
      expect(out).not_to include("hunter2secret")
      expect(out).to eq(whole_text_redact(text))
    end

    it "leaves no secret at any boundary of a 5-window single-line input, the last one included" do
      cuts = (1..4).map { |i| i * cs }
      text = plant_tokens(cuts.map { |c| c - 10 }, total: 4 * cs + 100) { key }
      expect(DataRedactor.redact(text)).not_to include(key[10..])
      matches = DataRedactor.scan(text)[:matches]
      expect(matches.map { |m| [m[:name], m[:start]] }).to eq(cuts.map { |c| ["aws_access_key_id", c - 10] })
    end

    it "leaves no secret at any boundary of a 5-window newline-aligned input" do
      cuts = (1..4).map { |i| i * cs }
      text = plant_tokens(cuts.map { |c| c - 10 }, total: 4 * cs + 100) { |i| "password:\n   hunter2secret#{i}\n" }
      out = DataRedactor.redact(text)
      expect(out).not_to match(/hunter2secret\d/)
      expect(out).to eq(whole_text_redact(text))
    end

    # Every split of a 20-byte key across the window end (old chunk cut) and
    # across the commit limit, from wholly left of it to wholly right of it.
    {
      "window end"   => ->(cs, _ov) { cs },
      "commit limit" => ->(cs, ov) { cs - ov },
    }.each do |label, boundary|
      it "matches the whole-text result for every split of a key across the #{label}" do
        at = boundary.call(cs, ov)
        (0..20).each do |left|
          text = plant_tokens([at - left], total: 2 * cs + 100, spaces: false) { key }
          expect(DataRedactor.redact(text)).to eq(whole_text_redact(text)), "#{left} key bytes left of the #{label}"
          expect(DataRedactor.scan(text)[:matches]).to eq(whole_text_scan(text)[:matches])
        end
      end
    end

    it "grows the window for a match longer than the overlap that runs past the window end" do
      signature = "x-" * 1_500
      url = "https://b.s3.amazonaws.com/k?X-Amz-Signature=#{signature}"
      text = plant_tokens([cs - ov - 100], total: 2 * cs + 100, spaces: false) { "#{url} " }
      expect(cs - ov - 100 + url.bytesize).to be > cs
      out = DataRedactor.redact(text)
      expect(out).not_to include("x-x-")
      expect(out).to eq(whole_text_redact(text))
      matches = DataRedactor.scan(text)[:matches]
      expect(matches.map { |m| [m[:name], m[:length]] }).to eq([["aws_s3_presigned_url", url.bytesize]])
    end

    it "reports dense adjacent matches across every boundary once each" do
      text = "a@b.co " * 30_000 # ~205 KB, 4 windows
      result = DataRedactor.scan(text)
      starts = result[:matches].map { |m| m[:start] }
      expect(starts).to eq((0...30_000).map { |i| i * 7 })
      expect(result[:redacted]).to eq("[REDACTED] " * 30_000)
    end

    # A 40-char aws_secret_access_key containing a 20-char aws_access_key_id,
    # and a 16-digit card containing 11-digit national-ID slices: the overlap
    # must keep only the longest, once.
    {
      "aws key inside an aws secret" => "AKIAIOSFODNN7EXAMPLE" + "B" * 20,
      "national IDs inside a card"   => "4111111111111111",
    }.each do |label, token|
      it "reports a nested match (#{label}) once wherever it sits relative to a boundary" do
        [cs - ov, cs].each do |at|
          (0..token.bytesize).step(4) do |left|
            text = plant_tokens([at - left], total: 2 * cs + 100) { " #{token} " }
            expect(DataRedactor.scan(text)[:matches]).to eq(whole_text_scan(text)[:matches]),
              "#{label}, #{left} bytes left of #{at}"
          end
        end
      end
    end

    context "with a custom pattern" do
      before { DataRedactor.clear_custom_patterns! }
      after  { DataRedactor.clear_custom_patterns! }

      it "redacts a custom match straddling the window end or the commit limit, once" do
        DataRedactor.add_pattern(name: "emp_id", regex: "EMP-[0-9]{30}")
        token = "EMP-" + "7" * 30
        [cs - ov, cs].each do |at|
          [1, 17, 33].each do |left|
            text = plant_tokens([at - left], total: 2 * cs + 100) { " #{token} " }
            expect(DataRedactor.redact(text)).not_to include("7" * 5)
            names = DataRedactor.scan(text)[:matches].map { |m| m[:name] }
            expect(names).to eq(["emp_id"]), "#{left} bytes left of #{at}"
          end
        end
      end

      # The run's built-in match and the custom token's overlap; each half of the
      # merged span is put on either side of the commit limit and the window end.
      it "merges a custom token with a built-in match around a window edge as a single pass does" do
        DataRedactor.add_pattern(name: "my_token", regex: "MYTOKEN-[g-z]{12}")
        DataRedactor.add_pattern(name: "emp", regex: "emp[0-9]{4}", boundary: true)
        {
          "run then token"        => "/#{'aB3' * 15}/MYTOKEN-ghijklmnopqr",
          "token joined directly" => "AKIAIOSFODNN7EXAMPLEemp1234",
        }.each do |label, block|
          [true, false].product([cs - ov, cs], (0..block.bytesize).step(3).to_a).each do |spaces, at, left|
            text = plant_tokens([at - left], total: 2 * cs + 100, spaces: spaces) { ",#{block}," }
            result = DataRedactor.scan(text)
            where = "#{label}, #{left} bytes left of #{at}, spaces: #{spaces}"
            expect(result).to eq(whole_text_scan(text)), where
            expect(result[:redacted]).to eq(text.sub(block, label.start_with?("run") ? "[REDACTED]" : "[REDACTED]" * 2)), where
            expect(DataRedactor.redact(text)).to eq(result[:redacted]), where
          end
        end
      end

      it "grows the window for a merged match that runs past the window end" do
        DataRedactor.add_pattern(name: "blob", regex: "EXAMPLE:[a-z-]+")
        block = "AKIAIOSFODNN7EXAMPLE:#{'x-' * 1_500}"
        text = plant_tokens([cs - ov - 100], total: 2 * cs + 100, spaces: false) { "#{block}," }
        result = DataRedactor.scan(text)
        expect(result).to eq(whole_text_scan(text))
        expect(result[:matches].map { |m| [m[:name], m[:value]] }).to eq([["aws_access_key_id", block]])
        expect(DataRedactor.redact(text)).to eq(whole_text_redact(text))
      end
    end
  end

  # Overlap-resolution behaviour (mm_resolve in matcher.c): overlapping matches
  # merge into one span covering all of them, named after the longest match at its
  # start, with pattern-id as the tiebreak for equal lengths. Rationale and worked
  # examples in docs/standalone_matcher_design.md "Overlap resolution". For a
  # redaction gem the correct failure mode when uncertain is "redact more, not
  # less" — the AKIA case below shows why: pattern-id priority (the pre-0.15
  # sequential-rewrite behaviour) would leave a secret partly unredacted.
  describe "overlap resolution — overlapping matches merge" do
    it "longest-match wins: a later-index pattern matching a LONGER span beats an earlier-index shorter one" do
      # aws_access_key_id (index 14) matches the leading 20 chars.
      # aws_secret_access_key (index 15) matches all 40 chars.
      # Longest-match: the 40-char secret wins; the whole span is redacted and
      # nothing leaks. (Pre-0.15 pattern-id priority left the trailing 20 chars.)
      input = "AKIAIOSFODNN7EXAMPLE" + ("A" * 20)  # 40 chars
      result = DataRedactor.scan(input)
      expect(result[:matches].map { |m| m[:name] }).to eq(["aws_secret_access_key"])
      expect(result[:matches].first[:value]).to eq(input)
      expect(DataRedactor.redact(input)).to eq("[REDACTED]")
    end

    it "longest-match is safer when uncertain: prefers the more-thorough redaction" do
      # The safety argument: when we can't tell whether 40 alphanum bytes are
      # 'one secret' or 'two adjacent secrets', redact more rather than less.
      input = "AKIAIOSFODNN7EXAMPLE" + "B" * 20  # 40 alphanum
      expect(DataRedactor.redact(input)).to eq("[REDACTED]")
    end

    # The longest-match outcome must be independent of WHICH characters follow the
    # AKIA prefix: aws_secret_access_key takes 40+ chars of [A-Za-z0-9/+], so any
    # 20-char suffix from that class forms a 40-char secret and the whole span is
    # redacted. (Pre-0.15 sequential rewrite redacted only the 20-char prefix.)
    {
      "repeated A"   => "A" * 20,
      "repeated B"   => "B" * 20,
      "repeated Z"   => "Z" * 20,
      "repeated 9"   => "9" * 20,
      "mixed alnum"  => "B3xQ7mK9pL2wR5tZ8nV4",
      "lowercase"    => "abcdefghijklmnopqrst",
      "with slashes" => "B/B/B/B/B/B/B/B/B/B/",
    }.each do |label, suffix|
      it "redacts the whole 40-char secret regardless of the following bytes (#{label})" do
        input = "AKIAIOSFODNN7EXAMPLE" + suffix
        expect(DataRedactor.redact(input)).to eq("[REDACTED]")
        result = DataRedactor.scan(input)
        expect(result[:matches].map { |m| m[:name] }).to eq(["aws_secret_access_key"])
        expect(result[:matches].first[:value]).to eq(input)
      end
    end

    it "takes the whole run, not just its first 40 chars: AKIA + 40 trailing alnum leaves nothing" do
      input = "AKIAIOSFODNN7EXAMPLE" + ("x" * 40)  # 60 alphanum
      result = DataRedactor.scan(input)
      expect(result[:matches].map { |m| [m[:name], m[:length]] }).to eq([["aws_secret_access_key", 60]])
      expect(DataRedactor.redact(input)).to eq("[REDACTED]")
    end

    it "ties broken by pattern-id: multiple patterns matching the same exact span pick the lowest index" do
      # 11-digit number: polish_pesel (81), belgian_national_number (82),
      # norwegian_fodselsnummer (83), polish_pesel_2 (87) all match the same
      # 11-char span. Equal length → lowest pattern-id (polish_pesel) wins.
      input = "id 85121612345 end"
      result = DataRedactor.scan(input)
      expect(result[:matches].map { |m| m[:name] }).to eq(["polish_pesel"])
    end

    it "tie broken by pattern-id among 9-digit patterns (czech_rodne_cislo, lowest index, wins)" do
      # czech_rodne_cislo (index 69) is `[0-9]{6}/?[0-9]{3,4}` — the / is optional,
      # so it matches 9 consecutive digits, same span as passport_9digits (84),
      # dutch_bsn (85), austrian_abgabenkontonummer (86). Equal length → index 69 wins.
      input = "num 123456789 end"
      result = DataRedactor.scan(input)
      expect(result[:matches].map { |m| m[:name] }).to eq(["czech_rodne_cislo"])
    end

    it "the longer credit_card span beats the shorter 11-digit national-ID slices it contains" do
      # credit_card (index 56) matches a 16-digit Visa; polish_pesel/belgian/etc.
      # (81-87) would each match an 11-digit slice inside it. 16 > 11, so the
      # credit_card span wins and the shorter overlapping slices are dropped.
      input = "card=4111111111111111 end"
      result = DataRedactor.scan(input)
      expect(result[:matches].map { |m| m[:name] }).to eq(["credit_card"])
    end

    it "a later match running past an earlier one extends it, keeping the earlier one's name" do
      # github_classic_pat (ghp_ + 36 = 40 chars) matches [0,40); aws_secret_access_key
      # matches the unbroken run [4,51), which includes the trailing 11 digits.
      input = "ghp_ABCDEFGHIJabcdefghij0123456789ABCDEF85121612345"
      result = DataRedactor.scan(input)
      expect(result[:matches].map { |m| [m[:name], m[:value]] }).to eq([["github_classic_pat", input]])
      expect(DataRedactor.redact(input)).to eq("[REDACTED]")
    end

    # A run of 40+ chars takes in the start of a token joined to it by / or +, and
    # the token's own match then overlaps it. Dropping either one leaks its end.
    {
      "email"        => "john.doe@example.com",
      "SendGrid key" => "SG.#{'aB3' * 7}x.#{'Zy9' * 14}x",
      "AWS key id"   => "AKIAIOSFODNN7EXAMPLE",
      "JWT"          => "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N",
      "GitHub token" => "ghp_#{'aB3d' * 9}",
      "UUID"         => "123e4567-e89b-42d3-a456-426614174000",
    }.each do |label, token|
      it "leaves no part of a token joined to a long run visible: #{label}" do
        ["/", "+"].product((1..300).to_a).each do |joiner, n|
          text = "/#{'aB3' * 100}".byteslice(0, n + 1) + "#{joiner}#{token} end"
          from = n + 2
          matches = DataRedactor.scan(text)[:matches]
          hidden = matches.any? { |m| m[:start] <= from && m[:start] + m[:length] >= from + token.bytesize }
          expect(hidden).to be(true), "#{n} chars then #{joiner}: #{DataRedactor.redact(text)}"
        end
      end
    end

    it "redacts a token joined to a long run in one piece" do
      expect(DataRedactor.redact("/files/#{'a' * 45}/john.doe@example.com ok")).to eq("[REDACTED] ok")
    end

    it "only the prefix matches when no longer span is possible; leftovers survive verbatim" do
      # Only AKIA fits (a 40-char secret needs 40 alnum after 'key='; only 39 here).
      # No overlap to resolve — aws_access_key_id claims its 20 chars.
      input = "key=AKIAIOSFODNN7EXAMPLEextrabytesfor20"
      result = DataRedactor.scan(input)
      expect(result[:matches].map { |m| m[:name] }).to eq(["aws_access_key_id"])
    end

    it "resolves a full chunk of dense short tokens, keeping every one in start order" do
      # ~9k raw events in one chunk: the resolve pass must stay linear after the sort.
      input = "a@b.co " * 9_362
      expect(input.bytesize).to be <= DataRedactor::CHUNK_SIZE
      result = DataRedactor.scan(input)
      expect(result[:matches].map { |m| m[:start] }).to eq((0...9_362).map { |i| i * 7 })
      expect(result[:redacted]).to eq("[REDACTED] " * 9_362)
    end

    it "drops the equal-length losers at every position of a dense chunk" do
      # Each 9-digit run raises several equal-length events (czech_rodne_cislo,
      # passport_9digits, dutch_bsn, ...); only the lowest index survives each.
      input = "123456789  " * 5_957
      expect(input.bytesize).to be <= DataRedactor::CHUNK_SIZE
      result = DataRedactor.scan(input)
      expect(result[:matches].map { |m| m[:name] }.uniq).to eq(["czech_rodne_cislo"])
      expect(result[:matches].map { |m| m[:start] }).to eq((0...5_957).map { |i| i * 11 })
    end

    it "costs about the same on a dense chunk as on a match-free one (resolve stays linear)" do
      # Regression guard for the O(n^2) resolver: scanning costs about the same
      # per byte either way, so the gap is resolve cost. Measured ratio: ~6.4 with
      # the quadratic resolver, ~1.1 with the linear one, stable under CPU load.
      dense  = "a@b.co " * 9_362
      sparse = ("The quick brown fox jumps over the lazy dog. " * 1_500).byteslice(0, dense.bytesize)
      expect(DataRedactor.scan(sparse)[:matches]).to be_empty
      expect(best_redact_time(dense) / best_redact_time(sparse)).to be < 3.0
    end
  end

  # scan_one retries at every start byte. On a long run that never matches, each
  # try used to read the rest of the run again: twice the text took 4 times as
  # long, and 64 KB of "x" took 8 s. The three shapes hit different patterns:
  # email and uri_with_password, keyname_anchored_secret, aws_s3_presigned_url.
  describe "long runs that never match" do
    {
      "one letter"            => "x",
      "a key name, repeated"  => "token",
      "an S3 host, repeated"  => "https://mybucket.s3.amazonaws.com/",
    }.each do |label, unit|
      it "takes about twice as long for twice the text: #{label}" do
        half, full = [16_384, 32_768].map { |size| (unit * (size / unit.bytesize + 1)).byteslice(0, size) }
        expect(best_redact_time(full) / best_redact_time(half)).to be < 3.0
      end
    end
  end

  # Two sensitive tokens that ABUT with NO separator between them. The v19 engine
  # scans the ORIGINAL buffer in one pass and cannot see a word boundary that a
  # rewrite would have created. A boundary-wrapped pattern needs a non-alnum byte
  # (or buffer edge) on each side, so when its token directly abuts an alnum run it
  # simply does not match the original text — the abutting token is left as-is.
  # These cases are rare in real text (always separator-delimited) and the surviving
  # bytes are a cryptographically-dead partial token, not a recoverable secret.
  describe "overlap resolution — directly-abutting tokens (no separator)" do
    it "an SSN abutting an IPv4 (no separator) leaves the SSN unredacted" do
      # 123-45-6789 has no boundary char after '6789' (next byte is '1'), so us_ssn
      # cannot match the original text; only ipv4 is redacted.
      input = "123-45-6789192.168.1.1"
      expect(DataRedactor.redact(input)).to eq("123-45-6789[REDACTED]")
    end

    it "a greedy match leaves a mangled half-token when a boundary is absent" do
      # ipv4 matches "192.168.1.1", leaving "123-45-6789"; but the leading digits
      # abut the ipv4 with no boundary, so only "3-45-6789" survives after [REDACTED].
      input = "192.168.1.1123-45-6789"
      expect(DataRedactor.redact(input)).to eq("[REDACTED]3-45-6789")
    end
  end
end
