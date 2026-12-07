module Ameba::Security::Flow::DefNames
  PATTERN     = /^[ \t]*(?:(?:private|protected|abstract)[ \t]+)*def[ \t]+(?:self\.)?([A-Za-z_]\w*[?!=]?)/m
  SOURCE_GLOB = "**/*.cr"

  def self.in(text : String) : Array(String)
    text.scan(PATTERN).map(&.[1])
  end

  def self.in_folder(folder : String) : Array(String)
    names = Set(String).new
    Dir.glob(File.join(folder, SOURCE_GLOB)) do |path|
      self.in(File.read(path)).each { |name| names << name }
    rescue ArgumentError
      next
    end
    names.to_a.sort!
  end
end
