module Ameba::Security::Flow
  def self.position(location : Crystal::Location) : {Int32, Int32}
    {location.line_number, location.column_number}
  end
end
