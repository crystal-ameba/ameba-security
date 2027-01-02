module Ameba::Security::Flow
  class Tracer
    MAX_DEPTH = 32

    NEUTRAL_METHODS = %w[
      to_i to_i8 to_i16 to_i32 to_i64 to_i128 to_u to_u8 to_u16 to_u32 to_u64 to_u128
      to_i? to_i8? to_i16? to_i32? to_i64? to_i128? to_u8? to_u16? to_u32? to_u64? to_u128?
      to_f to_f32 to_f64 to_f? to_f32? to_f64?
      size bytesize count
      empty? nil? blank? present? includes? starts_with? ends_with? matches? in? has_key?
      == != < > <= >= <=> === =~ !~
      hexdigest hexstring hash
    ]

    # Not part of NEUTRAL_METHODS, which is the base list of the rules that follow numbers.
    SCALAR_READS            = %w[as_i as_i? as_i64 as_i64? as_f as_f? as_f32 as_f32? as_bool as_bool?]
    DEFAULT_NEUTRAL_METHODS = NEUTRAL_METHODS + SCALAR_READS

    JOINING_METHODS     = %w[+ % join sprintf]
    REPLACEMENT_METHODS = %w[sub gsub insert]
    ARGUMENT_METHODS    = JOINING_METHODS + REPLACEMENT_METHODS
    LOOKUP_METHODS      = ["[]", "[]?", "dig", "dig?", "fetch"]
    BLOCK_VALUE_METHODS = %w[try map map! map_with_index map_with_index! compact_map flat_map join]
    SELECTING_METHODS   = %w[find find! select reject any? all? none?]

    # The tracer reads a block without the visitor, so it cannot follow a value through these nodes.
    UNREADABLE_NODES = {
      Crystal::Assign, Crystal::OpAssign, Crystal::MultiAssign, Crystal::TypeDeclaration, Crystal::UninitializedVar,
      Crystal::Global, Crystal::ControlExpression, Crystal::Yield, Crystal::ProcLiteral,
      Crystal::MacroExpression, Crystal::MacroIf, Crystal::MacroFor,
    }

    STDLIB_TYPES = Set.new({{ run("./stdlib/lists", "types").stringify.lines }})

    enum Route
      Direct
      HandedIn
      ThroughCall
    end

    record Reach, origin : Crystal::ASTNode, route : Route do
      def direct : Bool
        route.direct?
      end
    end

    # The assignments of one name that a trace has read. A new value that uses the old one, `name = name.strip`,
    # asks for an earlier assignment while its own is read, so a long row of them needs no depth.
    private class Reading
      @first : Int32
      @read : Int32
      @unchecked : Int32
      @clean = Array(Int32).new
      @running = false

      def initialize(@variable : AST::Variable)
        @first = @read = @unchecked = @variable.assignments.size
      end

      def all? : Bool
        @first == 0
      end

      def each_from(first : Int32, & : Int32 ->) : Nil
        @first = Math.min(first, @first)
        return if @running

        @running = true
        while @first < @read
          indexes = @first...@read
          @read = @first
          indexes.each { |index| yield index }
        end
        @running = false
      end

      # The last assignment that replaced the old value for `node` with one that the block calls clean.
      def last_clean(node : Crystal::ASTNode, & : AST::Assignment -> Bool) : Int32?
        known = @clean.find { |index| @variable.assignments[index].replaces?(node) }
        return known if known

        while @unchecked > 0
          @unchecked -= 1
          assignment = @variable.assignments[@unchecked]
          next unless yield assignment

          @clean << @unchecked
          return @unchecked if assignment.replaces?(node)
        end
      end
    end

    private record State,
      route : Route,
      depth : Int32 = 0,
      visited : Set(AST::Variable | AST::Scope) = Set(AST::Variable | AST::Scope).new.compare_by_identity,
      readings : Hash(AST::Variable, Reading) = Hash(AST::Variable, Reading).new do
      def deeper : State
        State.new(route, depth + 1, visited, readings)
      end

      def reading(variable : AST::Variable) : Reading
        readings[variable] ||= Reading.new(variable)
      end

      def accepts_handed_in? : Bool
        !route.direct?
      end

      def through_call? : Bool
        route.through_call?
      end

      def exhausted? : Bool
        depth > MAX_DEPTH
      end
    end

    def initialize(
      @sources : Array(TaintSource),
      @sanitizers : CallPatternSet = CallPatternSet.new,
      @neutral_methods : Array(String) = DEFAULT_NEUTRAL_METHODS,
      @argument_methods : Array(String) = ARGUMENT_METHODS,
    )
    end

    def origin(node : Crystal::ASTNode, scope : AST::Scope) : Crystal::ASTNode?
      trace(node, scope, State.new(Route::Direct))
    end

    def reach(node : Crystal::ASTNode, scope : AST::Scope) : Reach?
      Route.each do |route|
        found = trace(node, scope, State.new(route))
        return Reach.new(found, route) if found
      end
    end

    private def trace(node : Crystal::ASTNode, scope : AST::Scope, state : State) : Crystal::ASTNode?
      return if state.exhausted? || @sanitizers.matches?(node, scope) || neutral?(node)
      return node if @sources.any?(&.matches?(node, scope))
      return node if state.accepts_handed_in? && @sources.any?(&.handed_in?(node, scope))

      state = state.deeper
      name = variable_name(node, scope)
      return trace_variable(node, name, scope, state) if name
      return trace_call(node, scope, state) if node.is_a?(Crystal::Call)

      first_origin(children(node), scope, state)
    end

    private def variable_name(node : Crystal::ASTNode, scope : AST::Scope) : String?
      case node
      when Crystal::Var, Crystal::InstanceVar then node.name
      when Crystal::Call                      then scope.accessor_variable(node)
      end
    end

    private def trace_variable(node : Crystal::ASTNode, name : String, scope : AST::Scope, state : State) : Crystal::ASTNode?
      variable = scope.find_variable(name)
      return unless variable

      case variable.kind
      in .local?
        trace_assignments(node, variable, state)
      in .block_parameter?
        trace_block_parameter(variable, state) if state.visited.add?(variable)
      in .parameter?
        trace_parameter(node, variable, scope, state) if @sources.any?(&.follows_overwrite?(node, variable))
      end
    end

    private def trace_parameter(node : Crystal::ASTNode, variable : AST::Variable, scope : AST::Scope, state : State) : Crystal::ASTNode?
      origin = trace_assignments(node, variable, state)
      return origin if origin || !state.through_call? || last_clean(node, variable, state)

      node if @sources.any?(&.parameter?(variable, scope))
    end

    private def trace_assignments(node : Crystal::ASTNode, variable : AST::Variable, state : State) : Crystal::ASTNode?
      reading = state.reading(variable)
      return if reading.all?

      reading.each_from(first_readable(node, variable, state)) do |index|
        assignment = variable.assignments[index]
        origin = trace(assignment.value, assignment.scope, state)
        return origin if origin
      end
    end

    # A new value may hold the old one in a way that the tracer cannot see, so here only a clean one replaces it.
    private def first_readable(node : Crystal::ASTNode, variable : AST::Variable, state : State) : Int32
      return variable.first_readable(node) unless state.through_call?

      clean = last_clean(node, variable, state)
      clean ? variable.first_kept_by(clean) : 0
    end

    private def last_clean(node : Crystal::ASTNode, variable : AST::Variable, state : State) : Int32?
      state.reading(variable).last_clean(node) { |assignment| clean?(assignment.value, assignment.scope) }
    end

    # Nothing of an old value is left in it. A variable is not clean, it may hold a list that got the old value.
    private def clean?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      return true if @sanitizers.matches?(node, scope) || neutral?(node)
      return false if node.is_a?(Crystal::Var | Crystal::Call)

      parts = children(node)
      parts.empty? ? Flow.constant?(node, scope) : parts.all? { |part| clean?(part, scope) }
    end

    private def trace_block_parameter(variable : AST::Variable, state : State) : Crystal::ASTNode?
      owner = variable.owner
      return if owner.nil? || state.visited.includes?(variable.scope)

      scope = variable.scope.parent || variable.scope
      return trace(owner, scope, state) if !owner.name.in?(BLOCK_VALUE_METHODS) || configured?(owner, scope)

      trace_receiver(owner, scope, state) || trace_arguments(owner, scope, state)
    end

    private def configured?(call : Crystal::Call, scope : AST::Scope) : Bool
      @sanitizers.matches?(call, scope) || @sources.any?(&.matches?(call, scope))
    end

    private def trace_call(call : Crystal::Call, scope : AST::Scope, state : State) : Crystal::ASTNode?
      block = value_block(call)
      origin = block ? trace_block(call, block, scope, state) : trace_receiver(call, scope, state)
      origin || trace_arguments(call, scope, state)
    end

    # The parameters stand for the receiver, which is followed once, after the block.
    private def trace_block(call : Crystal::Call, block : Crystal::Block, scope : AST::Scope, state : State) : Crystal::ASTNode?
      inner = scope.child(block)
      state.visited << inner
      origin = trace(block.body, inner, state)
      return origin if origin

      reached = inner.variables.any? { |variable| variable.owner && state.visited.includes?(variable) }
      trace_receiver(call, scope, state) if reached
    end

    private def trace_receiver(call : Crystal::Call, scope : AST::Scope, state : State) : Crystal::ASTNode?
      call.obj.try { |receiver| trace(receiver, scope, state) }
    end

    private def trace_arguments(call : Crystal::Call, scope : AST::Scope, state : State) : Crystal::ASTNode?
      first_origin(Flow.argument_values(call), scope, state) if carries_arguments?(call, scope, state)
    end

    private def value_block(call : Crystal::Call) : Crystal::Block?
      block = call.block
      block if block && call.name.in?(BLOCK_VALUE_METHODS) && readable?(block)
    end

    private def readable?(block : Crystal::Block) : Bool
      names = AST::Scope.parameter_names(block)
      !NodeFinder.found_in?(block.body) do |node|
        UNREADABLE_NODES.any? { |type| type === node } || used_in_other_block?(names, node)
      end
    end

    # The tracer does not read the block of another method, so it would miss a parameter used there.
    # A block that only selects from its receiver returns nothing of its own. A call with an argument
    # may return that argument: `COLUMNS.find(name) { ... }`.
    private def used_in_other_block?(names : Array(String), node : Crystal::ASTNode) : Bool
      return false unless node.is_a?(Crystal::Call) && (block = node.block)
      return false if node.name.in?(BLOCK_VALUE_METHODS)
      return false if node.name.in?(SELECTING_METHODS) && Flow.argument_values(node).empty?

      NodeFinder.found_in?(block.body) { |part| part.is_a?(Crystal::Var) && part.name.in?(names) }
    end

    def self.neutral?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::Call) && node.name.in?(DEFAULT_NEUTRAL_METHODS)
    end

    private def neutral?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::Call) && node.name.in?(@neutral_methods)
    end

    private def first_origin(nodes : Array(Crystal::ASTNode), scope : AST::Scope, state : State) : Crystal::ASTNode?
      nodes.each do |node|
        origin = trace(node, scope, state)
        return origin if origin
      end
    end

    private def children(node : Crystal::ASTNode) : Array(Crystal::ASTNode)
      nodes = Array(Crystal::ASTNode).new
      case node
      when Crystal::Assign                     then nodes << node.value
      when Crystal::OpAssign                   then nodes << node.target << node.value
      when Crystal::StringInterpolation        then nodes.concat(node.expressions)
      when Crystal::RegexLiteral               then nodes << node.value
      when Crystal::Or, Crystal::And           then nodes << node.left << node.right
      when Crystal::Cast, Crystal::NilableCast then nodes << node.obj
      when Crystal::ReadInstanceVar            then nodes << node.obj
      when Crystal::Splat                      then nodes << node.exp
      else                                          branch_children(node, nodes)
      end
      nodes
    end

    private def branch_children(node : Crystal::ASTNode, nodes : Array(Crystal::ASTNode)) : Nil
      case node
      when Crystal::If, Crystal::Unless then nodes << node.then << node.else
      when Crystal::Case                then case_children(node, nodes)
      when Crystal::Expressions         then node.expressions.last?.try { |last| nodes << last }
      when Crystal::ExceptionHandler    then handler_children(node, nodes)
      else                                   literal_children(node, nodes)
      end
    end

    private def literal_children(node : Crystal::ASTNode, nodes : Array(Crystal::ASTNode)) : Nil
      case node
      when Crystal::ArrayLiteral, Crystal::TupleLiteral then nodes.concat(node.elements)
      when Crystal::HashLiteral                         then hash_children(node, nodes)
      when Crystal::NamedTupleLiteral                   then node.entries.each { |entry| nodes << entry.value }
      when Crystal::RangeLiteral                        then nodes << node.from << node.to
      end
    end

    private def handler_children(node : Crystal::ExceptionHandler, nodes : Array(Crystal::ASTNode)) : Nil
      nodes << node.body
      node.rescues.try &.each { |rescue_node| nodes << rescue_node.body }
      node.else.try { |branch| nodes << branch }
    end

    private def carries_arguments?(call : Crystal::Call, scope : AST::Scope, state : State) : Bool
      return true if call.name.in?(@argument_methods) || stdlib_type?(call.obj, scope)

      state.through_call? && !call.name.in?(LOOKUP_METHODS)
    end

    private def stdlib_type?(obj : Crystal::ASTNode?, scope : AST::Scope) : Bool
      obj = obj.name if obj.is_a?(Crystal::Generic) && RequestTypes.text?(obj)
      return false unless obj.is_a?(Crystal::Path)

      names = scope.constants.canonical(obj) || obj.names
      STDLIB_TYPES.includes?(names.join("::"))
    end

    private def case_children(node : Crystal::Case, nodes : Array(Crystal::ASTNode)) : Nil
      node.whens.each { |branch| nodes << branch.body }
      node.else.try { |branch| nodes << branch }
    end

    private def hash_children(node : Crystal::HashLiteral, nodes : Array(Crystal::ASTNode)) : Nil
      node.entries.each { |entry| nodes << entry.key << entry.value }
    end
  end
end
