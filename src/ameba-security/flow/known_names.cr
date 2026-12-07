module Ameba::Security::Flow::KnownNames
  STDLIB = Set.new({{ run("./stdlib/lists", "names").stringify.lines }})

  def self.stdlib?(name : String) : Bool
    STDLIB.includes?(name)
  end
end
