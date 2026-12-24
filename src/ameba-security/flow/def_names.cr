module Ameba::Security::Flow::DefNames
  PATTERN     = /^[ \t]*(?:(?:private|protected|abstract)[ \t]+)*def[ \t]+(?:self\.)?([A-Za-z_]\w*[?!=]?)/m
  SOURCE_GLOB = "**/*.cr"

  # `getter name : String, size` and `record Point, x : Int32`. The list goes on after a comma at the end of a line.
  ACCESSORS     = /^[ \t]*(?:(?:private|protected)[ \t]+)*(?:(?:class_)?(?:getter|property)([?!])?|record)[ \t(]+([^\n]+(?:(?<=,)\n[^\n]+)*)/m
  ACCESSOR_NAME = /(?:\A|,)\s*[:"]?([A-Za-z_]\w*)/

  # `column name : String`, in the text of a macro.
  DECLARATION = /^[ \t]*(?:private[ \t]+)?\w+[ \t(]+([a-z_]\w*)[ \t]*:[ \t]/m

  def self.in(text : String) : Array(String)
    text.scan(PATTERN).map(&.[1])
  end

  def self.of_accessors(text : String) : Array(String)
    text.scan(ACCESSORS).flat_map do |match|
      names = match[2].scan(ACCESSOR_NAME).map(&.[1])
      match[1]? ? names + names.map { |name| "#{name}?" } : names
    end
  end

  def self.of_declarations(text : String) : Array(String)
    text.scan(DECLARATION).map(&.[1])
  end

  def self.in_folder(folder : String, glob : String = SOURCE_GLOB, & : String -> Array(String)) : Array(String)
    names = Set(String).new
    Dir.glob(File.join(folder, glob)) do |path|
      names.concat(yield File.read(path))
    rescue ArgumentError
      next
    end
    names.to_a.sort!
  end
end
