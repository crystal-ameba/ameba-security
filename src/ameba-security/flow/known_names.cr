module Ameba::Security::Flow::KnownNames
  STDLIB = Set.new({{ read_file("#{__DIR__}/stdlib_names.txt").lines }})

  def self.stdlib?(name : String) : Bool
    STDLIB.includes?(name)
  end
end
