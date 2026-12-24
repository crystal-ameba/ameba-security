module Ameba::Security::Flow::KnownNames
  STDLIB         = Set.new({{ run("./stdlib/lists", "names").stringify.lines }})
  REQUEST_VALUES = Set.new({{ run("./stdlib/lists", "members").stringify.lines }})

  def self.stdlib?(name : String) : Bool
    STDLIB.includes?(name)
  end

  # True for a member of a standard library type that request data can have, such as `HTTP::Cookie` or `String`.
  def self.request_value_member?(name : String) : Bool
    REQUEST_VALUES.includes?(name)
  end
end
