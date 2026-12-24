RSpec.describe DataRedactor do
  describe ".redact" do

    # ---- Pattern 0: AWS Access Key ID ----
    it "redacts AWS Access Key ID (AKIA prefix)" do
      redacted?("key=AKIAIOSFODNN7EXAMPLE rest", "AKIAIOSFODNN7EXAMPLE")
    end

    it "redacts AWS Access Key ID (ASIA prefix)" do
      redacted?("key=ASIAIOSFODNN7EXAMPLE rest", "ASIAIOSFODNN7EXAMPLE")
    end

    # ---- Pattern 1: AWS Secret Access Key (40 base64 chars) ----
    it "redacts AWS Secret Access Key (40 base64 chars)" do
      secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
      redacted?("secret=#{secret}", secret)
    end

    # ---- Pattern 2: Italian Codice Fiscale (basic) ----
    it "redacts Italian Codice Fiscale (basic pattern)" do
      redacted?("CF: RSSMRA85M01H501Z end", "RSSMRA85M01H501Z")
    end

    # ---- Pattern 3: Passport letter prefix + digits ----
    it "redacts passport with 1-letter prefix" do
      redacted?("passport: A1234567 end", "A1234567")
    end

    it "redacts passport with 2-letter prefix" do
      redacted?("passport: AB1234567 end", "AB1234567")
    end

    # ---- Pattern 4: Passport 9 consecutive digits ----
    it "redacts 9-digit passport number (boundary)" do
      redacted?("passport: 123456789 end", "123456789")
    end

    it "does NOT redact digits inside a longer number (14+ digits)" do
      result = DataRedactor.redact("ref 12345678901234 ok")
      expect(result).not_to include("[REDACTED]")
    end

    # ---- Pattern 5: Google API Key ----
    it "redacts Google API Key" do
      key = "AIza" + "A" * 35
      redacted?("key=#{key} end", key)
    end

    # ---- Pattern 6: GitHub Personal Access Token ----
    it "redacts GitHub Personal Access Token" do
      token = "github_pat_" + "A" * 82
      redacted?("token=#{token} end", token)
    end

    # ---- Pattern 7: Slack Webhook URL ----
    it "redacts Slack Webhook URL" do
      url = "https://hooks.slack.com/services/T" + "A" * 8 + "/B" + "A" * 8 + "/" + "a" * 24
      redacted?("webhook=#{url} end", url)
    end

    # ---- Pattern 8: Stripe Secret Key ----
    it "redacts Stripe Secret Key" do
      key = "sk_live_" + "a" * 24
      redacted?("key=#{key} end", key)
    end

    # ---- Pattern 9: PEM private key header ----
    it "redacts RSA PEM private key header" do
      redacted?("data: -----BEGIN RSA PRIVATE KEY----- rest", "-----BEGIN RSA PRIVATE KEY-----")
    end

    it "redacts OpenSSH PEM private key header" do
      redacted?("data: -----BEGIN OPENSSH PRIVATE KEY----- rest", "-----BEGIN OPENSSH PRIVATE KEY-----")
    end

    it "redacts EC PEM private key header" do
      redacted?("data: -----BEGIN EC PRIVATE KEY----- rest", "-----BEGIN EC PRIVATE KEY-----")
    end

    # ---- Pattern 10: Italian IBAN ----
    it "redacts Italian IBAN" do
      redacted?("iban: IT60X0542811101000000123456 end", "IT60X0542811101000000123456")
    end

    # ---- Pattern 11: Credit card numbers ----
    it "redacts Visa 16-digit card number" do
      redacted?("card: 4111111111111111 end", "4111111111111111")
    end

    it "redacts Mastercard number" do
      redacted?("card: 5500005555555559 end", "5500005555555559")
    end

    it "redacts Amex card number" do
      redacted?("card: 378282246310005 end", "378282246310005")
    end

    # ---- Pattern 12: IPv4 address ----
    it "redacts IPv4 address" do
      redacted?("ip=192.168.1.100 end", "192.168.1.100")
    end

    # ---- Pattern 13: Scaleway Access Key ----
    it "redacts Scaleway Access Key" do
      redacted?("key=SCW12345ABCDE6789FGHIJ end", "SCW12345ABCDE6789FGHIJ")
    end

    # ---- Pattern 14: UUID v4 / Scaleway Secret Key ----
    it "redacts UUID v4" do
      redacted?("id=550e8400-e29b-41d4-a716-446655440000 end", "550e8400-e29b-41d4-a716-446655440000")
    end

    # ---- Pattern 15: France IBAN ----
    it "redacts French IBAN" do
      redacted?("iban: FR7630006000011234567890189 end", "FR7630006000011234567890189")
    end

    # ---- Pattern 16: Germany IBAN ----
    it "redacts German IBAN" do
      redacted?("iban: DE89370400440532013000 end", "DE89370400440532013000")
    end

    # ---- Pattern 17: Spain IBAN ----
    it "redacts Spanish IBAN" do
      redacted?("iban: ES9121000418450200051332 end", "ES9121000418450200051332")
    end

    # ---- Pattern 18: Netherlands IBAN ----
    it "redacts Dutch IBAN" do
      redacted?("iban: NL91ABNA0417164300 end", "NL91ABNA0417164300")
    end

    # ---- Pattern 19: Belgium IBAN ----
    it "redacts Belgian IBAN" do
      redacted?("iban: BE68539007547034 end", "BE68539007547034")
    end

    # ---- Pattern 20: Portugal IBAN ----
    it "redacts Portuguese IBAN" do
      redacted?("iban: PT50000201231234567890154 end", "PT50000201231234567890154")
    end

    # ---- Pattern 21: Ireland IBAN ----
    it "redacts Irish IBAN" do
      redacted?("iban: IE29AIBK93115212345678 end", "IE29AIBK93115212345678")
    end

    # ---- Pattern 22: Italian Codice Fiscale (omocodia) ----
    it "redacts Italian CF with omocodia characters" do
      redacted?("cf: RSSMRALPMNLH5LMZ end", "RSSMRALPMNLH5LMZ")
    end

    # ---- Pattern 23: French NIR / Social Security ----
    it "redacts French NIR (boundary)" do
      redacted?("nir: 185126203450342 end", "185126203450342")
    end

    # ---- Pattern 24: Spanish DNI ----
    it "redacts Spanish DNI (boundary)" do
      redacted?("dni: 12345678Z end", "12345678Z")
    end

    # ---- Pattern 25: Spanish NIE ----
    it "redacts Spanish NIE" do
      redacted?("nie: X1234567L end", "X1234567L")
    end

    # ---- Pattern 26: Dutch BSN ----
    it "redacts Dutch BSN (boundary)" do
      redacted?("bsn: 123456789 end", "123456789")
    end

    # ---- Pattern 27: Polish PESEL ----
    it "redacts Polish PESEL (boundary)" do
      redacted?("pesel: 85121612345 end", "85121612345")
    end

    # ---- Pattern 28: Sweden IBAN ----
    it "redacts Swedish IBAN" do
      redacted?("iban: SE4550000000058398257466 end", "SE4550000000058398257466")
    end

    # ---- Pattern 29: Denmark IBAN ----
    it "redacts Danish IBAN" do
      redacted?("iban: DK5000400440116243 end", "DK5000400440116243")
    end

    # ---- Pattern 30: Norway IBAN ----
    it "redacts Norwegian IBAN" do
      redacted?("iban: NO9386011117947 end", "NO9386011117947")
    end

    # ---- Pattern 31: Finland IBAN ----
    it "redacts Finnish IBAN" do
      redacted?("iban: FI2112345600000785 end", "FI2112345600000785")
    end

    # ---- Pattern 32: Belgian National Number ----
    it "redacts Belgian National Number (boundary)" do
      redacted?("nn: 85121612345 end", "85121612345")
    end

    # ---- Pattern 33: Swedish Personnummer ----
    it "redacts Swedish Personnummer" do
      redacted?("pnr: 850101-1234 end", "850101-1234")
    end

    # ---- Pattern 34: Danish CPR Number ----
    it "redacts Danish CPR Number" do
      redacted?("cpr: 010185-1234 end", "010185-1234")
    end

    # ---- Pattern 35: Norwegian Fødselsnummer ----
    it "redacts Norwegian Fødselsnummer (boundary)" do
      redacted?("fnr: 01018512345 end", "01018512345")
    end

    # ---- Pattern 36: Finnish HETU ----
    it "redacts Finnish HETU" do
      redacted?("hetu: 010185-123A end", "010185-123A")
    end

    # ---- Pattern 37: Poland IBAN ----
    it "redacts Polish IBAN" do
      redacted?("iban: PL61109010140000071219812874 end", "PL61109010140000071219812874")
    end

    # ---- Pattern 38: Austria IBAN ----
    it "redacts Austrian IBAN" do
      redacted?("iban: AT611904300234573201 end", "AT611904300234573201")
    end

    # ---- Pattern 39: Switzerland IBAN ----
    it "redacts Swiss IBAN" do
      redacted?("iban: CH9300762011623852957 end", "CH9300762011623852957")
    end

    # ---- Pattern 40: Czechia IBAN ----
    it "redacts Czech IBAN" do
      redacted?("iban: CZ6508000000192000145399 end", "CZ6508000000192000145399")
    end

    # ---- Pattern 41: Hungary IBAN ----
    it "redacts Hungarian IBAN" do
      redacted?("iban: HU42117730161111101800000000 end", "HU42117730161111101800000000")
    end

    # ---- Pattern 42: Romania IBAN ----
    it "redacts Romanian IBAN" do
      redacted?("iban: RO49AAAA1B31007593840000 end", "RO49AAAA1B31007593840000")
    end

    # ---- Pattern 43: Polish PESEL (duplicate slot) ----
    it "redacts Polish PESEL via pattern 43 (boundary)" do
      redacted?("id: 90010112345 end", "90010112345")
    end

    # ---- Pattern 44: Austrian Abgabenkontonummer ----
    it "redacts Austrian Abgabenkontonummer (boundary)" do
      redacted?("tax: 123456789 end", "123456789")
    end

    # ---- Pattern 45: Swiss AHV Number ----
    it "redacts Swiss AHV Number" do
      redacted?("ahv: 756.1234.5678.90 end", "756.1234.5678.90")
    end

    # ---- Pattern 46: Czech Rodné číslo ----
    it "redacts Czech Rodné číslo with slash" do
      redacted?("rc: 856121/1234 end", "856121/1234")
    end

    it "redacts Czech Rodné číslo without slash" do
      redacted?("rc: 8561211234 end", "8561211234")
    end

    # ---- Pattern 47: Hungarian Tax ID ----
    it "redacts Hungarian Tax ID (boundary)" do
      redacted?("tax: 8012345678 end", "8012345678")
    end

    # ---- Pattern 48: Romanian CNP ----
    it "redacts Romanian CNP (boundary)" do
      redacted?("cnp: 1850101123456 end", "1850101123456")
    end

    # ---- Pattern 0 upgrade: AWS Access Key ID (all prefixes) ----
    it "redacts AWS Access Key ID with ABIA prefix" do
      redacted?("key=ABIAIOSFODNN7EXAMPLE rest", "ABIAIOSFODNN7EXAMPLE")
    end

    it "redacts AWS Access Key ID with AGPA prefix" do
      redacted?("key=AGPAIOSFODNN7EXAMPLE rest", "AGPAIOSFODNN7EXAMPLE")
    end

    # ---- Pattern 9 upgrade: Generic PEM private key header ----
    it "redacts DSA PEM private key header" do
      redacted?("data: -----BEGIN DSA PRIVATE KEY----- rest", "-----BEGIN DSA PRIVATE KEY-----")
    end

    it "redacts ED25519 PEM private key header" do
      redacted?("data: -----BEGIN PRIVATE KEY----- rest", "-----BEGIN PRIVATE KEY-----")
    end

    # ---- Pattern 49: JWT ----
    it "redacts JWT token" do
      jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456_-xyz"
      redacted?("token=#{jwt} end", jwt)
    end

    # ---- Pattern 50: SendGrid API Key ----
    it "redacts SendGrid API Key" do
      key = "SG.abc123_def.ghi789-jkl012_mno"
      redacted?("key=#{key} end", key)
    end

    # ---- Pattern 51: Grafana API Token ----
    it "redacts Grafana API Token" do
      token = "eyJrIjoi" + "A" * 42
      redacted?("key=#{token} end", token)
    end

    # ---- Pattern 52: Amazon MWS Auth Token ----
    it "redacts Amazon MWS Auth Token" do
      token = "amzn.mws.a1b2c3d4-e5f6-a7b8-c9d0-e1f2a3b4c5d6"
      redacted?("token=#{token} end", token)
    end

    # ---- Pattern 53: Microsoft Teams Webhook ----
    it "redacts Microsoft Teams Webhook URL" do
      url = "https://example.webhook.office.com/webhookb2/a1b2c3d4-e5f6-a7b8-c9d0-e1f2a3b4c5d6@a1b2c3d4-e5f6-a7b8-c9d0-e1f2a3b4c5d6/IncomingWebhook/a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6/a1b2c3d4-e5f6-a7b8-c9d0-e1f2a3b4c5d6"
      redacted?("webhook=#{url} end", url)
    end

    # ---- Pattern 54: MongoDB Connection String ----
    it "redacts MongoDB connection string with credentials" do
      uri = "mongodb://admin:secretpass@db.example.com:27017/mydb"
      redacted?("db=#{uri} end", uri)
    end

    it "redacts MongoDB+srv connection string" do
      uri = "mongodb+srv://admin:secretpass@cluster0.example.net/mydb"
      redacted?("db=#{uri} end", uri)
    end

    # ---- Pattern 55: URI with Embedded Password ----
    it "redacts URI with embedded password" do
      uri = "postgres://user:s3cret@db.host.com"
      redacted?("conn=#{uri} end", uri)
    end

    # ---- Pattern 56: GPG Private Key ----
    it "redacts GPG private key header" do
      redacted?("data: -----BEGIN PGP PRIVATE KEY BLOCK----- rest", "-----BEGIN PGP PRIVATE KEY BLOCK-----")
    end

    # ---- Pattern 57: LaunchDarkly API Key ----
    it "redacts LaunchDarkly API key" do
      key = "sdk-" + "a" * 8 + "-" + "b" * 4 + "-" + "c" * 4 + "-" + "d" * 4 + "-" + "e" * 12
      redacted?("key=#{key} end", key)
    end

    it "redacts LaunchDarkly API key (api- prefix)" do
      key = "api-" + "a" * 8 + "-" + "b" * 4 + "-" + "c" * 4 + "-" + "d" * 4 + "-" + "e" * 12
      redacted?("key=#{key} end", key)
    end

    # ---- Pattern 58: ClickUp API Key ----
    it "redacts ClickUp API key" do
      key = "pk_1234567_" + "A" * 32
      redacted?("key=#{key} end", key)
    end

    # ---- Pattern 59: AWS S3 Presigned URL ----
    it "redacts AWS S3 presigned URL" do
      url = "https://mybucket.s3.amazonaws.com/myfile.txt?AWSAccessKeyId=AKIA1234&Expires=123&X-Amz-Signature=abc123"
      redacted?("url=#{url} end", url)
    end

    # ---- Pattern 60: SSH Public Key ----
    it "redacts SSH RSA public key" do
      key = "ssh-rsa " + "A" * 40
      redacted?("key=#{key} end", key)
    end

    it "redacts SSH ed25519 public key" do
      key = "ssh-ed25519 " + "A" * 40
      redacted?("key=#{key} end", key)
    end

    # ---- Pattern 61: GitHub Classic PAT ----
    it "redacts GitHub Classic PAT (ghp_ prefix)" do
      token = "ghp_" + "A" * 36
      redacted?("token=#{token} end", token)
    end

    # ---- Pattern 62: GitHub OAuth Token ----
    it "redacts GitHub OAuth Token (gho_ prefix)" do
      token = "gho_" + "A" * 36
      redacted?("token=#{token} end", token)
    end

    # ---- 0.6.1: Anthropic API Key ----
    it "redacts Anthropic API key (sk-ant-api03 prefix)" do
      key = "sk-ant-api03-" + "A" * 95
      redacted?("key=#{key} end", key)
    end

    # ---- 0.6.1: OpenAI Project API Key ----
    it "redacts OpenAI project API key (sk-proj prefix)" do
      key = "sk-proj-" + "A" * 80
      redacted?("key=#{key} end", key)
    end

    # ---- 0.6.1: GitLab Personal Access Token ----
    it "redacts GitLab Personal Access Token (glpat- prefix)" do
      token = "glpat-" + "abcdefghijklmnopqrst"
      redacted?("token=#{token} end", token)
    end

    # ---- 0.6.1: DigitalOcean PAT ----
    it "redacts DigitalOcean PAT (dop_v1_ prefix)" do
      token = "dop_v1_" + "0123456789abcdef" * 4
      redacted?("token=#{token} end", token)
    end

    # ---- 0.6.1: Databricks API Token ----
    it "redacts Databricks API token (dapi prefix)" do
      token = "dapi" + "0123456789abcdef0123456789abcdef"
      redacted?("token=#{token} end", token)
    end

    # ---- HashiCorp tokens ----
    it "redacts HashiCorp Vault service token (hvs. prefix)" do
      token = "hvs." + "A" * 95
      redacted?("token=#{token} end", token)
    end

    it "redacts HashiCorp Vault batch token (hvb. prefix)" do
      token = "hvb." + "B" * 150
      redacted?("token=#{token} end", token)
    end

    it "redacts a hvb. token longer than the 255-char cap" do
      # Upper bound is capped at POSIX RE_DUP_MAX (255) for musl portability
      # (was 300; musl regcomp rejects n>255). A 260-char token is still matched
      # and redacted — the original long base64url run no longer survives intact.
      token = "hvb." + "B" * 260
      result = DataRedactor.redact("token=#{token} end")
      expect(result).to include("[REDACTED]")
      expect(result).not_to include("B" * 256)
    end

    it "redacts HashiCorp Terraform Cloud API token (atlasv1)" do
      token = "abcdefghijklmn.atlasv1." + "C" * 65
      redacted?("token=#{token} end", token)
    end

    it "does not redact short hvs. string (below minimum length)" do
      short = "hvs.tooshort"
      expect(DataRedactor.redact(short)).to eq(short)
    end

    # ---- 0.6.1: Sentry DSN ----
    it "redacts Sentry DSN" do
      dsn = "https://" + "0" * 32 + "@o123456.ingest.sentry.io/7654321"
      redacted?("dsn=#{dsn} end", dsn)
    end

    it "redacts legacy Sentry DSN with secret" do
      dsn = "https://" + "0" * 32 + ":" + "f" * 32 + "@o123456.ingest.sentry.io/7654321"
      redacted?("dsn=#{dsn} end", dsn)
    end

    # ---- Pattern 63: US Social Security Number ----
    it "redacts US SSN" do
      redacted?("ssn: 123-45-6789 end", "123-45-6789")
    end

    # ---- Pattern 64: US ITIN ----
    it "redacts US ITIN" do
      redacted?("itin: 912-34-5678 end", "912-34-5678")
    end

    # ---- Pattern 65: UK National Insurance Number ----
    it "redacts UK NINO (no spaces)" do
      redacted?("nino: AB123456C end", "AB123456C")
    end

    it "redacts UK NINO (with spaces)" do
      redacted?("nino: AB 12 34 56 C end", "AB 12 34 56 C")
    end

    # ---- Pattern 66: Bearer Token ----
    it "redacts Bearer token" do
      token = "Bearer eyJhbGciOiJIUzI1Ni"
      redacted?("auth: #{token} end", token)
    end

    # ---- Bounded greedy tails (0.14.1): tokens longer than the {n,255} cap are
    # still neutralized. The engine matches and redacts a bounded prefix; only a
    # cryptographically-dead tail may survive. We assert the front is redacted and
    # the token's distinctive prefix is gone, not that the whole string vanishes. ----
    describe "bounded greedy tails neutralize over-long tokens" do
      # Each value is far longer than the 255-char cap so the tail exceeds the bound.
      {
        "JWT"       => "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "a" * 400,
        "Grafana"   => "eyJrIjoi" + "A" * 400,
        "SSH"       => "ssh-rsa " + "A" * 400,
        "Bearer"    => "Bearer " + "a" * 400,
        "Anthropic" => "sk-ant-api03-" + "A" * 400,
        "OpenAI"    => "sk-proj-" + "A" * 400,
        "SendGrid"  => "SG." + "a" * 400 + "." + "b" * 400,
      }.each do |name, token|
        it "neutralizes an over-255-char #{name} token" do
          result = DataRedactor.redact("x #{token} y")
          expect(result).to include("[REDACTED]"), "expected [REDACTED] in: #{result.inspect}"
          # The match starts at the prefix, so the distinctive prefix must be gone.
          prefix = token[0, 12]
          expect(result).not_to include(prefix), "expected prefix #{prefix.inspect} redacted"
        end
      end
    end

    # ---- Pattern 67: Email Address ----
    it "redacts email address" do
      redacted?("contact: john.doe@example.com end", "john.doe@example.com")
    end

    # ---- Pattern 68: International Phone Number ----
    it "redacts international phone number" do
      redacted?("phone: +1-555-123-4567 end", "+1-555-123-4567")
    end

    it "redacts phone number with spaces" do
      redacted?("phone: +44 20 7946 0958 end", "+44 20 7946 0958")
    end

    # ---- Pattern 69: Canadian SIN ----
    it "redacts Canadian SIN" do
      redacted?("sin: 123-456-789 end", "123-456-789")
    end

    # ---- Pattern 70: Brazilian CPF ----
    it "redacts Brazilian CPF" do
      redacted?("cpf: 123.456.789-09 end", "123.456.789-09")
    end

    # ---- Pattern 71: Brazilian CNPJ ----
    it "redacts Brazilian CNPJ" do
      redacted?("cnpj: 12.345.678/0001-95 end", "12.345.678/0001-95")
    end

    # ---- Pattern 72: South Korean RRN ----
    it "redacts South Korean RRN" do
      redacted?("rrn: 850101-1234567 end", "850101-1234567")
    end

    # ---- Pattern 73: Japanese My Number ----
    it "redacts Japanese My Number (12 digits)" do
      redacted?("mynumber: 123456789012 end", "123456789012")
    end

    # ---- Pattern 74: Australian TFN ----
    it "redacts Australian TFN (dashes)" do
      redacted?("tfn: 123-456-789 end", "123-456-789")
    end

    # ---- Pattern 75: Indian Aadhaar ----
    it "redacts Indian Aadhaar (spaces)" do
      redacted?("aadhaar: 1234 5678 9012 end", "1234 5678 9012")
    end

    it "redacts Indian Aadhaar (dashes)" do
      redacted?("aadhaar: 1234-5678-9012 end", "1234-5678-9012")
    end

    # ---- Pattern 76: Indian PAN ----
    it "redacts Indian PAN" do
      redacted?("pan: ABCDE1234F end", "ABCDE1234F")
    end

    # ---- Pattern 77: Mexican CURP ----
    it "redacts Mexican CURP" do
      redacted?("curp: GARC850101HDFRRL09 end", "GARC850101HDFRRL09")
    end

    # ---- Pattern 78: South African ID ----
    it "redacts South African ID (13 digits)" do
      redacted?("said: 8501015009087 end", "8501015009087")
    end

    # ---- General ----
    it "returns text unchanged when no sensitive data" do
      expect(DataRedactor.redact("Hello, world!")).to eq("Hello, world!")
    end

    it "handles empty string" do
      expect(DataRedactor.redact("")).to eq("")
    end

    it "raises TypeError for non-string input" do
      expect { DataRedactor.redact(123) }.to raise_error(TypeError)
    end

    it "redacts multiple sensitive values in one string" do
      input = "key=AKIAIOSFODNN7EXAMPLE cf=RSSMRA85M01H501Z"
      result = DataRedactor.redact(input)
      expect(result.scan("[REDACTED]").length).to be >= 2
    end
  end

  # ---- Pattern 88: Key-name-anchored secrets (KEY=VALUE / KEY: VALUE) ----
  describe "key-name-anchored secrets" do
    it "redacts an unquoted dotenv value and keeps the key" do
      expect(DataRedactor.redact("PASSWORD=hunter2horse"))
        .to eq("PASSWORD=[REDACTED]")
    end

    it "redacts a double-quoted value and keeps the quotes around the placeholder" do
      expect(DataRedactor.redact(%q{PASSWORD="hunter2horse"}))
        .to eq(%q{PASSWORD="[REDACTED]"})
    end

    it "redacts a single-quoted value" do
      expect(DataRedactor.redact(%q{password='s3cr3t value'}))
        .to eq(%q{password='[REDACTED]'})
    end

    it "redacts a YAML colon-separated value and keeps the key" do
      expect(DataRedactor.redact(%q{api_key: AKIAxxxxxxxxxxxxxxxx}))
        .to eq("api_key: [REDACTED]")
    end

    it "redacts a hashrocket-separated value and keeps the full => separator" do
      expect(DataRedactor.redact(%q{{:password=>"hunter2horse"}}))
        .to eq(%q{{:password=>"[REDACTED]"}})
    end

    it "redacts a spaced hashrocket value (Ruby 3.4 Hash#inspect style)" do
      expect(DataRedactor.redact(%q{{:token => "hunter2horse"}}))
        .to eq(%q{{:token => "[REDACTED]"}})
    end

    it "redacts an unquoted hashrocket value" do
      expect(DataRedactor.redact("password=>hunter2horse next"))
        .to eq("password=>[REDACTED] next")
    end

    it "does not treat a hashrocket elsewhere in the text as a separator" do
      input = "a => b, x = y => z"
      expect(DataRedactor.redact(input)).to eq(input)
    end

    it "does not match the key word followed by a doubled separator" do
      input = "password ==> hunter2horse"
      expect(DataRedactor.redact(input)).to eq(input)
    end

    it "is case-insensitive on the key name" do
      expect(DataRedactor.redact("Secret=abcdef123456"))
        .to eq("Secret=[REDACTED]")
    end

    it "keeps a compound key whose secret word is a prefix segment" do
      expect(DataRedactor.redact("POSTGRES_DB_PASSWORD=ciaosadfhusafd"))
        .to eq("POSTGRES_DB_PASSWORD=[REDACTED]")
    end

    it "keeps a compound key whose secret word is a suffix segment" do
      expect(DataRedactor.redact(%q{PASSWORD_POSTGRES="lamiapassword"}))
        .to eq(%q{PASSWORD_POSTGRES="[REDACTED]"})
    end

    it "preserves a value containing punctuation like ^ and -" do
      expect(DataRedactor.redact("DB_PASSWORD=ciaosadfhusafd^asg-X"))
        .to eq("DB_PASSWORD=[REDACTED]")
    end

    it "redacts only the value, leaving trailing context intact" do
      expect(DataRedactor.redact("DB_PASSWORD=p@ssw0rd-2026 next"))
        .to eq("DB_PASSWORD=[REDACTED] next")
    end

    it "does not redact the word in prose (no separator)" do
      input = "Please reset your password to continue"
      expect(DataRedactor.redact(input)).to eq(input)
    end

    it "does not redact a value shorter than the 6-char minimum" do
      input = "pwd=ab"
      expect(DataRedactor.redact(input)).to eq(input)
    end

    it "redacts an unquoted value from exactly 6 characters up" do
      expect(DataRedactor.redact("password=abcde")).to eq("password=abcde")
      expect(DataRedactor.redact("password=abcdef")).to eq("password=[REDACTED]")
    end

    it "redacts a quoted value of any length" do
      expect(DataRedactor.redact('password="a"')).to eq('password="[REDACTED]"')
    end

    it "tags key-name-anchored matches as :credentials" do
      result = DataRedactor.redact("PASSWORD=hunter2horse", only: [:credentials])
      expect(result).to eq("PASSWORD=[REDACTED]")
    end

    it "is excluded when :credentials is filtered out" do
      input = "PASSWORD=hunter2horse"
      expect(DataRedactor.redact(input, except: [:credentials])).to eq(input)
    end

    it "keeps every byte around an embedded NUL" do
      input = "before\0after AKIAIOSFODNN7EXAMPLE tail\0"
      expect(DataRedactor.redact(input)).to eq("before\0after [REDACTED] tail\0")
    end
  end

  # The value must go in full and the key must stay readable: a 40-char AWS block
  # may not start inside the key name, which would end it before the value does.
  describe "long values after key=" do
    aws_doc_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

    {
      "password= after other text, 40 chars" => ["ab,password=", "Q" * 40],
      "password= after other text, 100 chars" => ["ab,password=", "Q" * 100],
      "password=, 31 chars (key and value make 40)" => ["password=", "Q" * 31],
      "password=, 32 chars" => ["password=", "Q" * 32],
      "token=, 50 chars" => ["token=", "Q" * 50],
      "api_key=, 50 chars" => ["api_key=", "Q" * 50],
      "AWS_SECRET_ACCESS_KEY=, 40 chars" => ["AWS_SECRET_ACCESS_KEY=", aws_doc_key],
      "an unrecognised key, 40 chars" => ["SOME_VAR=", aws_doc_key],
      "a short unrecognised key, 40 chars" => ["sig=", aws_doc_key],
      "an unrecognised key, 75 chars" => ["signature=", "Q" * 75],
      "an unrecognised key, 86 chars and == padding" => ["AccountKey=", "#{'Q' * 86}=="],
      "an unrecognised key, 255 chars" => ["signature=", "Q" * 255],
    }.each do |label, (key, value)|
      it "redacts the whole value and keeps the key: #{label}" do
        expect(DataRedactor.redact("#{key}#{value}")).to eq("#{key}[REDACTED]")
        expect(DataRedactor.redact("#{key}#{value} end")).to eq("#{key}[REDACTED] end")
      end
    end

    it "redacts both sides of an = inside a value" do
      expect(DataRedactor.redact("token=abcdef=#{'D' * 40}")).to eq("token=[REDACTED]=[REDACTED]")
    end

    it "reports the value's own span in scan" do
      match = DataRedactor.scan("AWS_SECRET_ACCESS_KEY=#{aws_doc_key}")[:matches]
      expect(match.map { |m| [m[:tag], m[:value], m[:start]] }).to eq([[:credentials, aws_doc_key, 22]])
    end

    {
      "unpadded" => aws_doc_key,
      "ending in =" => "#{'Q' * 39}=",
      "ending in ==" => "#{'Q' * 38}==",
    }.each do |label, value|
      it "still redacts a bare 40-char value #{label}" do
        expect(DataRedactor.redact("x #{value} y")).to eq("x [REDACTED] y")
      end
    end

    it "leaves no tail on a bare run of 41 to 255 chars" do
      [41, 79, 81, 255].each do |n|
        expect(DataRedactor.redact("x #{'Q' * n} y")).to eq("x [REDACTED] y"), "#{n} chars"
      end
    end

    it "caps one match at 255 chars, so a run just over it keeps the excess" do
      expect(DataRedactor.redact("x #{'Q' * 265} y")).to eq("x [REDACTED]#{'Q' * 10} y")
      expect(DataRedactor.redact("x #{'Q' * 295} y")).to eq("x [REDACTED][REDACTED] y")
    end

    it "leaves a bare 39-char value alone" do
      input = "x #{'Q' * 39} y"
      expect(DataRedactor.redact(input)).to eq(input)
    end

    it "leaves a value under 40 chars alone when the key is unrecognised" do
      input = "sessionid=#{'0123456789abcdef' * 2}"
      expect(DataRedactor.redact(input)).to eq(input)
    end

    it "leaves pieces under 40 chars around an inner = alone when the key is unrecognised" do
      input = "sig=#{'Ab1' * 8}=#{'Cd2' * 8}"
      expect(DataRedactor.redact(input)).to eq(input)
    end
  end

  describe "boundary-wrapped tokens sharing a one-byte separator" do
    it "redacts both IDs in a comma-separated list" do
      expect(DataRedactor.redact("ids: 123456789,987654321")).to eq("ids: [REDACTED],[REDACTED]")
    end

    it "redacts both SSNs separated by a space" do
      expect(DataRedactor.redact("123-45-6789 123-45-6789")).to eq("[REDACTED] [REDACTED]")
    end

    it "redacts every line of newline-separated IDs" do
      expect(DataRedactor.redact("1234567890\n1234567890\n1234567890"))
        .to eq("[REDACTED]\n[REDACTED]\n[REDACTED]")
    end

    it "still needs a non-alphanumeric byte before the token" do
      expect(DataRedactor.redact("x123456789,987654321")).to eq("x123456789,[REDACTED]")
    end

    # One token per distinct winning pattern. Shadowed slots (passport_9digits,
    # dutch_bsn at 9 digits, us_itin, ...) lose to a lower index on the same span,
    # so a 9-digit run must come out :national_id via czech_rodne_cislo, never
    # :travel via passport_9digits.
    [
      ["korean_rrn",         "850101-1234567"],
      ["swiss_ahv",          "756.1234.5678.90"],
      ["finnish_hetu",       "010185-123A"],
      ["czech_rodne_cislo",  "856121/1234"],
      ["czech_rodne_cislo",  "123456789"],
      ["us_ssn",             "123-45-6789"],
      ["canadian_sin",       "123-456-789"],
      ["indian_pan",         "ABCDE1234F"],
      ["spanish_dni",        "12345678Z"],
      ["french_nir",         "185126203450342"],
      ["south_african_id",   "8501015800085"],
      ["japanese_my_number", "123456789012"],
      ["polish_pesel",       "85121612345"],
      ["dutch_bsn",          "12345678"]
    ].each do |name, token|
      [" ", ",", "\n"].each do |sep|
        it "redacts all three #{name} tokens (#{token}) joined by #{sep.inspect} with the right tag" do
          alone = DataRedactor.scan(token)[:matches]
          expect(alone.map { |m| m[:name] }).to eq([name])

          input  = [token, token, token].join(sep)
          result = DataRedactor.scan(input)
          expect(result[:redacted]).to eq((["[REDACTED]"] * 3).join(sep))
          expect(result[:matches].map { |m| [m[:name], m[:tag], m[:start]] })
            .to eq((0..2).map { |i| [name, alone.first[:tag], i * (token.length + 1)] })
          expect(DataRedactor.redact(input)).to eq(result[:redacted])
        end
      end
    end
  end
end
