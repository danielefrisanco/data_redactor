require "tmpdir"
require "rails"
require "action_controller/railtie"
require "rack/mock"
require "data_redactor/railtie"

RSpec.describe DataRedactor::Railtie do
  # Each example boots a throwaway Rails application so the real initializer
  # chain runs. Rails memoizes `Rails.application`, so every app needs its own
  # anonymous class and a reset of the global handles between examples.
  # `formatter:` stands in for `config.log_formatter`: assigning `config.logger`
  # makes Rails' `initialize_logger` skip the branch that would apply
  # `log_formatter`, so the spec applies it to the supplied logger directly.
  def boot(logger_io = StringIO.new, formatter: nil, tagged: false, &configure)
    logger = tagged ? ActiveSupport::Logger.new(logger_io) : ::Logger.new(logger_io)
    logger.formatter = formatter if formatter
    logger = ActiveSupport::TaggedLogging.new(logger) if tagged

    # `root` points at a temp dir so booting these apps doesn't create a `log/`
    # directory in the repo.
    # No `config.load_defaults`: on Rails 7.0 it calls `remove_method(:name)` on
    # TimeWithZone's singleton, which only succeeds once per process and so
    # breaks the second app booted in these specs. The Railtie doesn't depend on
    # any framework default, so booting without them is faithful enough.
    root = Dir.mktmpdir("data_redactor-railtie-spec")
    app_class = Class.new(::Rails::Application) do
      config.eager_load = false
      config.logger = logger
      config.root = root
      config.secret_key_base = "x" * 64
      config.hosts.clear
    end
    app_class.configure(&configure) if configure
    app_class.initialize!
    app_class.instance
  end

  # Rails keeps application state in class-level globals, and `set_autoload_paths`
  # freezes `ActiveSupport::Dependencies.autoload_paths` on the first `initialize!`
  # — a second boot in the same process would then `unshift` onto a frozen array.
  # Reset both the globals and those arrays around every example.
  around do |example|
    previous_app = ::Rails.application
    previous_logger = ::Rails.logger
    previous_autoload = ActiveSupport::Dependencies.autoload_paths
    previous_autoload_once = ActiveSupport::Dependencies.autoload_once_paths

    # `initialize_logger` is `Rails.logger ||= config.logger`, so a leftover
    # global from a previous example would win over this example's logger.
    ::Rails.logger = nil
    # The Railtie declares `config.data_redactor` once in its class body, so a
    # single OrderedOptions instance is shared by every app booted in this
    # process. Real apps boot once; specs must restore the defaults each time.
    shared = DataRedactor::Railtie.config.data_redactor
    shared.clear
    shared.logger = true
    shared.filter_parameters = true
    shared.placeholder = DataRedactor::PLACEHOLDER_DEFAULT
    ::Rails.app_class = nil
    ::Rails.application = nil
    ::Rails::Application.instance_variable_set(:@instance, nil)
    ActiveSupport::Dependencies.autoload_paths = previous_autoload.dup
    ActiveSupport::Dependencies.autoload_once_paths = previous_autoload_once.dup

    example.run
  ensure
    ::Rails.app_class = previous_app&.class
    ::Rails.application = previous_app
    ::Rails.logger = previous_logger
    ActiveSupport::Dependencies.autoload_paths = previous_autoload
    ActiveSupport::Dependencies.autoload_once_paths = previous_autoload_once
  end

  # `Rails.logger` is a BroadcastLogger on modern Rails; the redacting formatter
  # is installed on each sink, not on the broadcast itself.
  def formatter_for(logger)
    logger.respond_to?(:broadcasts) ? logger.broadcasts.first.formatter : logger.formatter
  end

  def get(app, path)
    app.routes.draw { get "/ping", to: ->(_env) { [200, {}, ["pong"]] } }
    app.call(Rack::MockRequest.env_for(path)).first
  end

  # A proc or method can be run without +call+.
  def run_every_way(formatter)
    args = ["INFO", Time.now, nil, "mail alice@example.com"]
    lines = [
      formatter.call(*args), formatter[*args], formatter.===(*args), run_as_block(*args, &formatter),
      (formatter >> ->(line) { line }).call(*args), (->(line) { line } << formatter).call(*args),
      formatter.curry[args[0]][args[1]][args[2]][args[3]]
    ]
    lines << formatter.yield(*args) if formatter.respond_to?(:yield)
    lines
  end

  def run_as_block(*args)
    yield(*args)
  end

  describe "logger wiring" do
    it "adds redaction to the existing formatter" do
      io = StringIO.new
      boot(io)

      expect(formatter_for(::Rails.logger)).to be_a(DataRedactor::Railtie::RedactingFormatter)

      ::Rails.logger.info("auth failed for alice@example.com")
      expect(io.string).to include("[REDACTED]")
      expect(io.string).not_to include("alice@example.com")
    end

    it "keeps the app's own formatting" do
      custom = ->(_severity, _time, _progname, msg) { "CUSTOM #{msg}\n" }
      io = StringIO.new
      boot(io, formatter: custom)

      ::Rails.logger.info("token AKIAIOSFODNN7EXAMPLE here")
      expect(io.string).to start_with("CUSTOM ")
      expect(io.string).to include("[REDACTED]")
      expect(io.string).not_to include("AKIAIOSFODNN7EXAMPLE")
    end

    it "leaves the logger alone when disabled" do
      io = StringIO.new
      boot(io) { config.data_redactor.logger = false }

      expect(formatter_for(::Rails.logger)).not_to be_a(DataRedactor::Railtie::RedactingFormatter)

      ::Rails.logger.info("auth failed for alice@example.com")
      expect(io.string).to include("alice@example.com")
    end

    it "does not double-wrap an already-wrapped formatter" do
      io = StringIO.new
      boot(io, formatter: DataRedactor::Integrations::Logger.new)

      formatter = formatter_for(::Rails.logger)
      expect(formatter).to be_a(DataRedactor::Integrations::Logger)
      inner = formatter.instance_variable_get(:@inner)
      expect(inner).not_to be_a(DataRedactor::Integrations::Logger)
    end
  end

  describe "with Rails' tagged logger" do
    let(:io) { StringIO.new }

    it "serves a request" do
      app = boot(io, tagged: true)

      expect(get(app, "/ping")).to eq(200)
    end

    it "serves a request with config.log_tags" do
      app = boot(io, tagged: true) { config.log_tags = [:request_id] }

      expect(get(app, "/ping")).to eq(200)
    end

    it "keeps the tags on the request line and redacts it" do
      app = boot(io, tagged: true) { config.log_tags = ["api"] }
      get(app, "/ping?email=alice@example.com")

      expect(io.string).to include("[api] Started GET")
      expect(io.string).not_to include("alice@example.com")
    end

    it "redacts the message and the tags of a tagged block" do
      boot(io, tagged: true)
      ::Rails.logger.tagged("job", "bob@example.com") { ::Rails.logger.info("mail alice@example.com") }

      expect(io.string).to include("[job] [[REDACTED]] mail [REDACTED]")
    end

    it "does not repeat tags on a logger returned by tagged without a block" do
      boot(io, tagged: true)
      ::Rails.logger.tagged("req") { ::Rails.logger.tagged("job").info("mail alice@example.com") }

      expect(io.string).to include("[req] [job] mail [REDACTED]")
    end

    it "redacts on a copy of a lambda formatter too" do
      boot(io, tagged: true, formatter: ->(_severity, _time, _progname, msg) { "OWN #{msg}\n" })
      ::Rails.logger.tagged("job").info("mail alice@example.com")

      expect(io.string).to include("OWN [job] mail [REDACTED]")
    end

    it "redacts however a lambda formatter is run" do
      boot(io, tagged: true, formatter: ->(_severity, _time, _progname, msg) { "#{msg}\n" })

      expect(run_every_way(formatter_for(::Rails.logger))).to all(eq("mail [REDACTED]\n"))
    end
  end

  describe "formatter shapes" do
    let(:io) { StringIO.new }

    it "redacts a formatter that defines call on the object itself" do
      formatter = Object.new
      def formatter.call(_severity, _time, _progname, msg)
        "OWN #{msg}\n"
      end
      boot(io, formatter: formatter)
      ::Rails.logger.info("mail alice@example.com")

      expect(io.string).to include("OWN mail [REDACTED]")
    end

    it "redacts with a frozen formatter" do
      formatter = Object.new
      def formatter.call(_severity, _time, _progname, msg)
        "#{msg}\n"
      end
      boot(io, formatter: formatter.freeze)
      ::Rails.logger.info("mail alice@example.com")

      expect(io.string).to include("mail [REDACTED]")
    end

    it "redacts however a lambda formatter is run" do
      boot(io, formatter: ->(_severity, _time, _progname, msg) { "#{msg}\n" }.freeze)

      expect(run_every_way(formatter_for(::Rails.logger))).to all(eq("mail [REDACTED]\n"))
    end

    it "redacts however a method formatter is run" do
      formatter = Object.new
      def formatter.line(_severity, _time, _progname, msg)
        "#{msg}\n"
      end
      boot(io, formatter: formatter.method(:line))

      expect(run_every_way(formatter_for(::Rails.logger))).to all(eq("mail [REDACTED]\n"))
    end
  end

  describe "filter_parameters wiring" do
    it "appends a redacting filter" do
      app = boot

      filter = app.config.filter_parameters.last
      expect(filter).to respond_to(:call)

      value = +"card 4111111111111111"
      filter.call("notes", value)
      expect(value).to include("[REDACTED]")
      expect(value).not_to include("4111111111111111")
    end

    it "preserves filters the app already configured" do
      app = boot { config.filter_parameters += [:password] }

      expect(app.config.filter_parameters).to include(:password)
      expect(app.config.filter_parameters.last).to respond_to(:call)
    end

    it "appends nothing when disabled" do
      app = boot { config.data_redactor.filter_parameters = false }

      expect(app.config.filter_parameters.none? { |f| f.respond_to?(:call) }).to be(true)
    end
  end

  describe "redaction options" do
    it "forwards only: to both surfaces" do
      io = StringIO.new
      app = boot(io) { config.data_redactor.only = :financial }

      ::Rails.logger.info("card 4111111111111111 and alice@example.com")
      expect(io.string).to include("[REDACTED]")
      expect(io.string).to include("alice@example.com")

      value = +"card 4111111111111111 and alice@example.com"
      app.config.filter_parameters.last.call("notes", value)
      expect(value).to include("alice@example.com")
      expect(value).not_to include("4111111111111111")
    end

    it "forwards except: to both surfaces" do
      io = StringIO.new
      app = boot(io) { config.data_redactor.except = ["email"] }

      ::Rails.logger.info("alice@example.com and card 4111111111111111")
      expect(io.string).to include("alice@example.com")
      expect(io.string).not_to include("4111111111111111")

      value = +"alice@example.com and card 4111111111111111"
      app.config.filter_parameters.last.call("notes", value)
      expect(value).to include("alice@example.com")
      expect(value).not_to include("4111111111111111")
    end

    it "forwards placeholder: to both surfaces" do
      io = StringIO.new
      app = boot(io) { config.data_redactor.placeholder = :tagged }

      ::Rails.logger.info("contact alice@example.com")
      expect(io.string).to include("[REDACTED:CONTACT]")

      value = +"contact alice@example.com"
      app.config.filter_parameters.last.call("notes", value)
      expect(value).to include("[REDACTED:CONTACT]")
    end
  end
end
