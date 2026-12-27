# frozen_string_literal: true

require "fileutils"
require "open3"
require "rbconfig"
require "tmpdir"

# A gem compiled on install has one extension, a precompiled gem has one per Ruby
# version, in a folder named after it. Each example builds such a lib/ and loads it
# in a Ruby of its own.
RSpec.describe "loading the extension" do
  ruby_minor = RUBY_VERSION[/\d+\.\d+/]
  extension  = "data_redactor.#{RbConfig::CONFIG["DLEXT"]}"
  source     = File.expand_path("../lib", __dir__)

  def load_gem(lib)
    script = 'require "data_redactor"; ' \
             'puts $LOADED_FEATURES.grep(/data_redactor\.(so|bundle)\z/), DataRedactor.redact("a@example.com")'
    # Ruby 3.2+ requires BUNDLER_SETUP at start, and Bundler loads this repo's version.rb.
    env = { "RUBYOPT" => nil, "RUBYLIB" => nil, "BUNDLER_SETUP" => nil }
    Open3.capture2e(env, RbConfig.ruby, "-I", lib, "-e", script)
  end

  around do |example|
    Dir.mktmpdir do |dir|
      @lib = File.join(File.realpath(dir), "lib")
      FileUtils.mkdir_p(File.join(@lib, "data_redactor"))
      Dir.glob("**/*.rb", base: source).each do |file|
        FileUtils.mkdir_p(File.dirname(File.join(@lib, file)))
        FileUtils.cp(File.join(source, file), File.join(@lib, file))
      end
      example.run
    end
  end

  { "a precompiled gem" => "data_redactor/#{ruby_minor}", "a gem compiled on install" => "data_redactor" }
    .each do |gem, folder|
    it "works in #{gem}" do
      target = File.join(@lib, folder, extension)
      FileUtils.mkdir_p(File.dirname(target))
      FileUtils.cp(File.join(source, "data_redactor", extension), target)

      output, status = load_gem(@lib)

      expect(status).to be_success, output
      expect(output.lines(chomp: true)).to eq([target, "[REDACTED]"])
    end
  end

  it "reports why the extension of this Ruby can't be loaded, instead of trying another" do
    broken = File.join(@lib, "data_redactor", ruby_minor, extension)
    FileUtils.mkdir_p(File.dirname(broken))
    File.write(broken, "not a library")
    FileUtils.cp(File.join(source, "data_redactor", extension), File.join(@lib, "data_redactor"))

    output, status = load_gem(@lib)

    expect(status).not_to be_success
    expect(output).to match(/#{Regexp.escape(broken)}.*LoadError/)
  end

  it "raises LoadError when there is no extension for this Ruby" do
    output, status = load_gem(@lib)

    expect(status).not_to be_success
    expect(output).to include("LoadError")
  end
end
