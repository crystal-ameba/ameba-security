module Ameba::Security::Support
  # Finds the checks that limit request data before a value is used. One instance serves one file.
  class CheckedValues
    MEMBER_METHOD   = "in?"
    LIST_METHODS    = %w[includes? has_key?]
    NEGATED_MATCH   = "!~"
    PATTERN_METHODS = %w[matches? match =~] + [NEGATED_MATCH]
    ELEMENT_METHODS = %w[all? any? none?]
    NUMBER_METHODS  = Flow::Tracer::NEUTRAL_METHODS.select(&.starts_with?("to_")) + Flow::Tracer::SCALAR_READS
    TEXT_CONVERSION = "to_s"

    private record Check, names : Array(String) do
      def about?(name : String) : Bool
        names.includes?(name)
      end
    end

    # A block parameter has no `value`. `copied` is the text of a value that the name now holds too.
    private record Write, name : String, value : Crystal::ASTNode? = nil, copied : String? = nil do
      def about?(other : String) : Bool
        name == other
      end
    end

    private alias Step = Check | Write

    @limited_when_read = Hash(UInt64, Bool).new
    @request_values = Hash(UInt64, Bool).new

    def self.limited_by(call : Crystal::Call) : Array(Crystal::ASTNode)
      case call.name
      when MEMBER_METHOD         then [call.obj].compact
      when .in?(LIST_METHODS)    then call.args
      when .in?(PATTERN_METHODS) then [call.obj, call.args.first?].compact
      when .in?(ELEMENT_METHODS) then limits_elements?(call.block) ? [call.obj].compact : Array(Crystal::ASTNode).new
      else                            Array(Crystal::ASTNode).new
      end
    end

    private def self.limits_elements?(block : Crystal::Block?) : Bool
      return false unless block && block.args.size == 1

      element = block.args.first
      Flow::NodeFinder.found_in?(block.body) do |node|
        next false unless node.is_a?(Crystal::Call)

        values = number_conversion?(node) ? [node.obj] : limited_by(node)
        values.any? { |value| without_conversion(value) == element }
      end
    end

    # With `strict: false` a number may be followed by any text.
    private def self.number_conversion?(call : Crystal::Call) : Bool
      call.name.in?(NUMBER_METHODS) && Flow.argument_values(call).empty?
    end

    private def self.without_conversion(value : Crystal::ASTNode?) : Crystal::ASTNode?
      value.is_a?(Crystal::Call) && value.name == TEXT_CONVERSION ? value.obj : value
    end

    def initialize(@sources : Array(Flow::TaintSource), @sanitizers : Flow::CallPatternSet)
      @tracer = Flow::Tracer.new(@sources, @sanitizers)
    end

    # True when all request data in the value is limited. With `direct`, data that went through an unknown method may be left.
    def checked?(value : Crystal::ASTNode, value_scope : AST::Scope, use : Crystal::ASTNode, scope : AST::Scope, direct : Bool) : Bool
      code = code_before(use, scope)
      limited = LimitedValues.new(@sanitizers) do |node, node_scope|
        limited_when_read?(node, node_scope) || limited_after_read?(node, node_scope, code, scope)
      end
      rest = Flow::Tracer.new(@sources, limited).reach(value, value_scope)
      rest.nil? || (direct && !rest.direct)
    end

    private def limited_when_read?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      @limited_when_read.put_if_absent(node.object_id) do
        name = node.to_s
        variable = scope.find_variable(name)
        steps = code_before(node, scope).steps
        start = steps.rindex { |step| step.is_a?(Write) && step.about?(name) && new_value?(step, variable) }
        limited?(name, start ? steps.skip(start + 1) : steps)
      end
    end

    # A check of a copy does not limit the value when the copy is replaced after it.
    private def limited?(name : String, steps : Array(Step)) : Bool
      names = Set{name}
      checked = Set(String).new
      steps.each do |step|
        case step
        in Check
          checked.concat(step.names.select(&.in?(names)))
        in Write
          next if step.about?(name)

          step.copied.in?(names) ? names.add(step.name) : names.delete(step.name)
          checked.delete(step.name)
        end
      end
      !checked.empty?
    end

    # A later check of the name is a check of this value only while the name holds it.
    private def limited_after_read?(node : Crystal::ASTNode, node_scope : AST::Scope, code : CodeReader, scope : AST::Scope) : Bool
      name = node.to_s
      place = code.places[node.object_id]?
      return false unless place && node_scope.find_variable(name) == scope.find_variable(name)

      later = code.steps.skip(place).select(&.about?(name))
      !later.empty? && later.all?(Check)
    end

    private def new_value?(step : Write, variable : AST::Variable?) : Bool
      value = step.value
      return true unless value

      assignment = variable.try(&.assignments.find(&.value.same?(value)))
      return false unless assignment

      @request_values.put_if_absent(value.object_id) { !@tracer.reach(value, assignment.scope).nil? }
    end

    private def code_before(use : Crystal::ASTNode, scope : AST::Scope) : CodeReader
      CodeReader.new(use, scopes(scope)).tap { |reader| scope.root.node.accept(reader) }
    end

    private def scopes(scope : AST::Scope) : Array(Crystal::ASTNode)
      outer = scope.parent
      outer ? scopes(outer) << scope.node : [scope.node]
    end

    private class LimitedValues < Flow::CallPatternSet
      def initialize(sanitizers : Flow::CallPatternSet, &@limited : Crystal::ASTNode, AST::Scope -> Bool)
        super(sanitizers.to_a)
      end

      def matches?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
        super || @limited.call(node, scope)
      end
    end

    # Reads the code in the order in which it runs, up to the use.
    private class CodeReader < Crystal::Visitor
      getter steps = Array(Step).new
      getter places = Hash(UInt64, Int32).new

      @used = false
      @outside = false
      @negated = false
      @plain_counts : Bool?

      def initialize(@use : Crystal::ASTNode, @scopes : Array(Crystal::ASTNode))
      end

      def visit_any(node : Crystal::ASTNode) : Bool
        !@used
      end

      def end_visit_any(node : Crystal::ASTNode) : Nil
        places[node.object_id] = steps.size
        @used = true if node.same?(@use)
      end

      def visit(node : Crystal::Call) : Bool
        names = CheckedValues.limited_by(node)
        steps << Check.new(names.map(&.to_s)) if !@outside && !names.empty? && protects?(node)
        true
      end

      def visit(node : Crystal::Not) : Bool
        @negated = !@negated
        node.exp.accept(self)
        @negated = !@negated
        false
      end

      def visit(node : Crystal::Assign) : Bool
        node.value.accept(self)
        write(node.target, node.value, copied: node.value.to_s)
        false
      end

      def visit(node : Crystal::TypeDeclaration) : Bool
        node.value.try do |value|
          value.accept(self)
          write(node.var, value, copied: value.to_s)
        end
        false
      end

      def visit(node : Crystal::OpAssign) : Bool
        node.value.accept(self)
        write(node.target, node.value)
        false
      end

      def visit(node : Crystal::MultiAssign) : Bool
        node.values.each(&.accept(self))
        paired = node.values.size == node.targets.size
        node.targets.each_with_index do |target, index|
          next write(target, node.values[index], copied: node.values[index].to_s) if paired

          node.values.each { |value| write(target, value) }
        end
        false
      end

      def visit(node : Crystal::If | Crystal::Unless) : Bool
        read_condition(node.cond, plain_counts: node.is_a?(Crystal::If) == holds_use?(node.then))
        node.then.accept(self) unless holds_use?(node.else)
        node.else.accept(self)
        false
      end

      def visit(node : Crystal::Case) : Bool
        node.cond.try(&.accept(self))
        used_inside = holds_use?(node)
        node.whens.each do |branch|
          branch.conds.each(&.accept(self))
          branch.body.accept(self) if !used_inside || holds_use?(branch.body)
        end
        node.else.try(&.accept(self))
        false
      end

      def visit(node : Crystal::Block) : Bool
        enter(node, AST::Scope.parameter_names(node), node.body)
      end

      def visit(node : Crystal::ProcLiteral) : Bool
        enter(node, node.def.args.map(&.name), node.def.body)
      end

      def visit(node : Crystal::Def) : Bool
        scope?(node)
      end

      def visit(node : Crystal::ASTNode) : Bool
        true
      end

      # Another handler can check the same name, but a value that a block assigns stays after the block.
      private def enter(scope : Crystal::ASTNode, parameters : Array(String), body : Crystal::ASTNode) : Bool
        before = @outside
        @outside = !scope?(scope)
        parameters.each { |name| steps << Write.new(name) } unless @outside
        body.accept(self)
        @outside = before
        false
      end

      private def read_condition(condition : Crystal::ASTNode, plain_counts : Bool) : Nil
        outer_plain_counts, outer_negated = @plain_counts, @negated
        @plain_counts, @negated = plain_counts, false
        condition.accept(self)
        @plain_counts, @negated = outer_plain_counts, outer_negated
      end

      # `halt env, 403 if RESERVED.includes?(name)` lets every other name pass.
      private def protects?(check : Crystal::Call) : Bool
        plain_counts = @plain_counts
        return true if plain_counts.nil? || check.name.in?(ELEMENT_METHODS)

        plain_counts == (@negated == (check.name == NEGATED_MATCH))
      end

      # The use can stand in the value: `name = clean(name)`.
      private def write(target : Crystal::ASTNode, value : Crystal::ASTNode, copied : String? = nil) : Nil
        steps << Write.new(target.to_s, value, copied) unless @used
      end

      private def holds_use?(node : Crystal::ASTNode) : Bool
        Flow::NodeFinder.found_in?(node, &.same?(@use))
      end

      private def scope?(node : Crystal::ASTNode) : Bool
        @scopes.any?(&.same?(node))
      end
    end
  end
end
