module Ameba::Security
  enum Confidence
    Low
    Medium
    High

    def lower : Confidence?
      Confidence.from_value?(value - 1)
    end
  end
end
