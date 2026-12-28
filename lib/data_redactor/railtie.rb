# frozen_string_literal: true

require "rails/railtie"
require "data_redactor"
require "data_redactor/integrations/logger"
require "data_redactor/integrations/rails"

module DataRedactor
  # Rails wiring for data_redactor. Requiring this file installs a Railtie that
  # adds redaction to the Rails logger's formatter and appends a
  # `filter_parameters` entry, so an app gets redaction without writing either
  # integration by hand.
  #
  # Rails is never a runtime dependency of the gem: this file is only loaded
  # when the application requires it, following the same opt-in pattern as
  # every other integration.
  #
  # @example Enable everything with the defaults
  #   # Gemfile
  #   gem "data_redactor", require: "data_redactor/railtie"
  #
  # @example Tune it from an initializer
  #   # config/initializers/data_redactor.rb
  #   Rails.application.configure do
  #     config.data_redactor.only        = [:credentials, :financial]
  #     config.data_redactor.placeholder = :tagged
  #     config.data_redactor.logger      = false   # leave the logger alone
  #   end
  class Railtie < ::Rails::Railtie
    config.data_redactor = ActiveSupport::OrderedOptions.new
    config.data_redactor.logger = true
    config.data_redactor.filter_parameters = true
    config.data_redactor.placeholder = DataRedactor::PLACEHOLDER_DEFAULT

    # `only`/`except` are read with `[]` rather than the OrderedOptions reader:
    # `only` and `except` are Enumerable methods, so the reader would return a
    # Method-backed result instead of nil when the app never set them.
    #
    # @api private
    # @param config [ActiveSupport::OrderedOptions] the `config.data_redactor` options
    # @return [Hash] kwargs for {DataRedactor.redact}
    def self.redaction_options(config)
      {
        only: config[:only],
        except: config[:except],
        placeholder: config.placeholder
      }
    end

    initializer "data_redactor.filter_parameters" do |app|
      options = app.config.data_redactor
      next unless options.filter_parameters

      app.config.filter_parameters += [
        Integrations::Rails.filter(**Railtie.redaction_options(options))
      ]
    end

    # Runs after `initialize_logger` so redaction is added to whatever formatter
    # the app ended up with (Rails' own, lograge, a JSON formatter).
    initializer "data_redactor.logger", after: :initialize_logger do |app|
      options = app.config.data_redactor
      next unless options.logger

      Railtie.wrap_logger(::Rails.logger, Railtie.redaction_options(options))
    end

    # Redaction added to the formatter a logger already has. A wrapper object in
    # its place would lose everything else the formatter answers to, and Rails'
    # tagged logging calls +tagged+ and +push_tags+ on it.
    #
    # @api private
    module RedactingFormatter
      # @return [String] the formatted line, redacted
      def call(severity, time, progname, msg)
        DataRedactor.redact(super.to_s, **@data_redactor_options)
      end

      # Rails 7.0 copies the formatter with +dup+ for +logger.tagged("x")+
      # without a block. +dup+ leaves this module behind, and on a lambda the
      # instance variable too.
      #
      # @return [Object] the copy, redacting like the original
      def dup
        copy = super
        copy.singleton_class.prepend(RedactingFormatter)
        copy.instance_variable_set(:@data_redactor_options, @data_redactor_options)
        copy
      end
    end

    # A BroadcastLogger writes to each of its sinks directly, so a formatter set
    # on the broadcast itself never runs — each sink has to be wrapped instead.
    #
    # @api private
    # @param logger [#formatter, ActiveSupport::BroadcastLogger, nil] logger to wrap
    # @param options [Hash] kwargs forwarded to {Integrations::Logger}
    # @return [void]
    def self.wrap_logger(logger, options)
      return if logger.nil?

      if logger.respond_to?(:broadcasts)
        logger.broadcasts.each { |sink| wrap_logger(sink, options) }
        return
      end

      return unless logger.respond_to?(:formatter) && logger.respond_to?(:formatter=)

      formatter = logger.formatter || ::Logger::Formatter.new
      return if formatter.is_a?(Integrations::Logger)

      # A frozen formatter can't be added to, so it gets a wrapper. It can't be a
      # tagged logger's either: Rails extends that one.
      if formatter.frozen?
        logger.formatter = Integrations::Logger.new(inner: formatter, **options)
        return
      end

      # prepend, not extend: a +call+ defined on the object itself sits above an
      # extended module and would skip redaction.
      formatter.singleton_class.prepend(RedactingFormatter)
      formatter.instance_variable_set(:@data_redactor_options, options)
      logger.formatter = formatter
    end
  end
end
