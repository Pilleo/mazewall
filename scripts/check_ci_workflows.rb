# frozen_string_literal: true

require "psych"

root = File.expand_path("..", __dir__)
files = ARGV.empty? ? Dir.glob("{.github/workflows/*,.github/actions/**/action}.{yml,yaml}", base: root) : ARGV
abort "No workflow or action YAML found" if files.empty?

files.each do |file|
  path = File.expand_path(file, root)
  documents = Psych.parse_stream(File.read(path), filename: file).children
  unless documents.size == 1 && documents.first.root.is_a?(Psych::Nodes::Mapping)
    abort "#{file}: expected one YAML mapping"
  end
rescue Psych::SyntaxError => error
  abort error.message
end

puts "Validated YAML syntax for #{files.size} workflows and actions"
