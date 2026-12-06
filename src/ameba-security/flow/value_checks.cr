module Ameba::Security::Flow
  class ValueChecks
    CHECK_METHODS = %w[in? includes? matches? =~ starts_with? ends_with? ==]
    MAX_ROUNDS    = 8

    def initialize(@scope : Crystal::ASTNode, &@derive : String -> Array(String))
    end

    def self.new(scope : Crystal::ASTNode) : ValueChecks
      new(scope) { |_| Array(String).new }
    end

    def seeds(value : Crystal::ASTNode, frame : Frame) : Set(String)
      forms = Set{value.to_s}
      return forms unless value.is_a?(Crystal::Var)

      frame.lookup(value.name).try(&.assignments.each { |assignment| forms << assignment.value.to_s })
      forms
    end

    def checked?(seeds : Set(String)) : Bool
      forms = grow(seeds.dup)
      finder = CheckFinder.new(forms)
      @scope.accept(finder)
      finder.found?
    end

    private def grow(forms : Set(String)) : Set(String)
      pairs = assigned_pairs
      MAX_ROUNDS.times do
        before = forms.size
        forms.concat(forms.flat_map { |form| @derive.call(form) })
        pairs.each { |(target, value)| forms << target if forms.includes?(value) }
        break if forms.size == before
      end
      forms
    end

    private def assigned_pairs : Array({String, String})
      collector = AssignmentCollector.new
      @scope.accept(collector)
      collector.pairs
    end

    private class AssignmentCollector < Crystal::Visitor
      getter pairs = Array({String, String}).new

      def visit(node : Crystal::Assign)
        value = node.value
        pairs << {node.target.to_s, value.to_s}
        pairs << {node.target.to_s, value.left.to_s} if value.is_a?(Crystal::Or)
        true
      end

      def visit(node : Crystal::ASTNode)
        true
      end
    end

    private class CheckFinder < Crystal::Visitor
      getter? found = false

      def initialize(@forms : Set(String))
      end

      def visit(node : Crystal::Call)
        @found = true if check?(node)
        true
      end

      def visit(node : Crystal::ASTNode)
        true
      end

      private def check?(call : Crystal::Call) : Bool
        return false unless call.name.in?(CHECK_METHODS)

        call.obj.try { |obj| @forms.includes?(obj.to_s) } || call.args.any? { |arg| @forms.includes?(arg.to_s) } || false
      end
    end
  end
end
