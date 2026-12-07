module Ameba::Security::Flow
  class MethodNames
    IDENTIFIER  = /\A[A-Za-z_][A-Za-z0-9_]*[?!=]?\z/
    MARK_SUFFIX = /[?!=]\z/
    WORD_BEFORE = "(?<![A-Za-z0-9_])"
    WORD_AFTER  = "(?![A-Za-z0-9_])"
    ALTERNATIVE = "|"

    @pattern : Regex?
    @everywhere : Bool

    def self.of(methods : Array(HelperMethod)) : MethodNames
      new(methods.reject(&.places.empty?).map(&.name).uniq!)
    end

    def initialize(@names : Array(String))
      @everywhere = @names.any? { |name| !name.matches?(IDENTIFIER) }
      @pattern = word_pattern unless @everywhere || @names.empty?
    end

    def empty? : Bool
      @names.empty?
    end

    def mentioned_in?(text : String) : Bool
      return false if empty?
      return true if @everywhere

      @pattern.try(&.matches?(text)) || false
    rescue ArgumentError
      true
    end

    private def word_pattern : Regex
      stems = @names.map { |name| Regex.escape(name.sub(MARK_SUFFIX, "")) }.uniq!
      Regex.new("#{WORD_BEFORE}(?:#{stems.join(ALTERNATIVE)})#{WORD_AFTER}")
    end
  end
end
