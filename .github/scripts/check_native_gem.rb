# frozen_string_literal: true

# Install a built native gem into an empty folder and use it, with the Ruby that runs
# this script. The specs only load the extension compiled in the source tree, so without
# this nothing runs the file users get: 0.7.2 to 0.18.2 shipped native gems that raised
# LoadError on require.
#
#   ruby .github/scripts/check_native_gem.rb pkg/data_redactor-X.Y.Z-PLATFORM.gem

require "open3"
require "rbconfig"
require "tmpdir"

gem_file = File.expand_path(ARGV.fetch(0))
minor    = RUBY_VERSION[/\d+\.\d+/]

USE_GEM = <<~'RUBY'
  require "data_redactor"
  DataRedactor.add_pattern(name: "employee_id", regex: "EMP-[0-9]{6}")
  puts $LOADED_FEATURES.grep(/data_redactor\.(so|bundle)\z/)
  puts DataRedactor.redact("a@example.com EMP-123456 end")
RUBY

Dir.mktmpdir do |dir|
  home = File.realpath(dir)
  env  = { "GEM_HOME" => home, "GEM_PATH" => home,
           "RUBYOPT" => nil, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil, "BUNDLER_SETUP" => nil }

  output, status = Open3.capture2e(env, RbConfig.ruby, "-S", "gem", "install", "--local",
                                   "--no-document", "--install-dir", home, gem_file)
  abort "FAIL: Ruby #{RUBY_VERSION} can't install #{File.basename(gem_file)}\n#{output}" unless status.success?

  output, status = Open3.capture2e(env, RbConfig.ruby, "-e", USE_GEM)
  abort "FAIL: Ruby #{RUBY_VERSION} can't use #{File.basename(gem_file)}\n#{output}" unless status.success?

  extension, redacted = output.lines(chomp: true)
  unless extension.start_with?(home) && extension.include?("/lib/data_redactor/#{minor}/") &&
         redacted == "[REDACTED] [REDACTED] end"
    abort "FAIL: Ruby #{RUBY_VERSION} loaded the wrong file or didn't redact\n#{output}"
  end
end

puts "PASS: Ruby #{RUBY_VERSION} (#{RUBY_PLATFORM}) installs and uses #{File.basename(gem_file)}"
