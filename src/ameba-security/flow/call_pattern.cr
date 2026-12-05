module Ameba::Security::Flow
  struct CallPattern
    getter name : String
    getter receiver : Array(String)?
    getter? any_receiver : Bool

    def self.parse(pattern : String) : CallPattern
      index = pattern.rindex('.')
      case
      when pattern.starts_with?('#') then new(pattern.lchop('#'), any_receiver: true)
      when index                     then new(pattern[(index + 1)..], pattern[0...index].lchop("::").split("::"))
      else                                new(pattern)
      end
    end

    def initialize(@name : String, @receiver : Array(String)? = nil, *, @any_receiver : Bool = false)
    end

    def matches?(node : Crystal::ASTNode) : Bool
      return false unless node.is_a?(Crystal::Call) && node.name == name

      obj = node.obj
      return true if any_receiver?
      return obj.nil? unless receiver = @receiver

      obj.is_a?(Crystal::Path) && obj.names.last(receiver.size) == receiver
    end
  end

  class CallPatternSet
    include Enumerable(CallPattern)

    @patterns : Array(CallPattern)

    def self.from_config(entries : Enumerable(String), builtin : Enumerable(String) = Array(String).new) : CallPatternSet
      CallPatternSet.new(builtin.to_a + entries.map { |entry| config_pattern(entry) })
    end

    private def self.config_pattern(entry : String) : String
      entry.includes?('.') || entry.starts_with?('#') ? entry : "##{entry}"
    end

    def initialize(patterns : Enumerable(String) = Array(String).new)
      @patterns = patterns.map { |pattern| CallPattern.parse(pattern) }
    end

    def each(& : CallPattern ->)
      @patterns.each { |pattern| yield pattern }
    end

    def matches?(node : Crystal::ASTNode) : Bool
      any?(&.matches?(node))
    end
  end
end
