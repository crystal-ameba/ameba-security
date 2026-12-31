module Ameba::Security::Flow
  class ValueChecks
    CHECK_METHODS = %w[in? includes? matches? match match! =~ !~ starts_with? ends_with? ==]
    MAX_ROUNDS    = 8

    NO_CALLS = Array(Crystal::Call).new

    # `ignored` lists calls that do not count as a check.
    def initialize(@scope : Crystal::ASTNode, @ignored : Array(Crystal::Call) = NO_CALLS, &@derive : String -> Array(String))
    end

    def self.new(scope : Crystal::ASTNode) : ValueChecks
      new(scope) { |_| Array(String).new }
    end

    def self.check?(call : Crystal::Call, forms : Set(String)) : Bool
      return false unless call.name.in?(CHECK_METHODS)

      call.obj.try { |obj| forms.includes?(obj.to_s) } || call.args.any? { |arg| forms.includes?(arg.to_s) } || false
    end

    def seeds(value : Crystal::ASTNode, frame : Frame) : Set(String)
      forms = Set{value.to_s}
      return forms unless value.is_a?(Crystal::Var)

      frame.lookup(value.name).try(&.assignments.each { |assignment| forms << assignment.value.to_s })
      forms
    end

    def checked?(seeds : Set(String), before : Crystal::ASTNode) : Bool
      checked?(seeds, before.location)
    end

    def checked?(seeds : Set(String), before : Crystal::Location? = nil) : Bool
      forms = grow(seeds.dup)
      finder = CheckFinder.new(forms, before, @ignored)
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

      @guarding = 0

      def initialize(@forms : Set(String), @before : Crystal::Location?, @ignored : Array(Crystal::Call))
      end

      def visit(node : Crystal::Call)
        @found = true if ValueChecks.check?(node, @forms) && preceding?(node) && !ignored?(node)
        true
      end

      def visit(node : Crystal::If | Crystal::Unless)
        return true unless guards_limit?(node)

        @guarding += 1
        node.cond.accept(self)
        @guarding -= 1
        node.then.accept(self)
        node.else.accept(self)
        false
      end

      def visit(node : Crystal::ASTNode)
        true
      end

      private def ignored?(call : Crystal::Call) : Bool
        @ignored.any?(&.same?(call))
      end

      private def preceding?(call : Crystal::Call) : Bool
        limit = @before
        location = call.location
        return true unless limit && location

        @guarding > 0 || Flow.position(location) < Flow.position(limit)
      end

      private def guards_limit?(node : Crystal::If | Crystal::Unless) : Bool
        limit = @before
        first = node.then.location
        last = node.then.end_location
        return false unless limit && first && last

        Flow.position(first) <= Flow.position(limit) <= Flow.position(last)
      end
    end
  end
end
