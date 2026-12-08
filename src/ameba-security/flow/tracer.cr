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

    JOINING_METHODS     = %w[+ % join sprintf]
    REPLACEMENT_METHODS = %w[sub gsub insert]
    ARGUMENT_METHODS    = JOINING_METHODS + REPLACEMENT_METHODS
    LOOKUP_METHODS      = ["[]", "[]?", "dig", "dig?", "fetch"]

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

    private record State, visited : Set(Binding), depth : Int32, route : Route = Route::Direct do
      def deeper : State
        State.new(visited, depth + 1, route)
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
      @neutral_methods : Array(String) = NEUTRAL_METHODS,
      @argument_methods : Array(String) = ARGUMENT_METHODS,
    )
    end

    def origin(node : Crystal::ASTNode, frame : Frame) : Crystal::ASTNode?
      trace(node, frame, State.new(Set(Binding).new, 0))
    end

    def reach(node : Crystal::ASTNode, frame : Frame) : Reach?
      Route.each do |route|
        found = trace(node, frame, State.new(Set(Binding).new, 0, route))
        return Reach.new(found, route) if found
      end
    end

    private def trace(node : Crystal::ASTNode, frame : Frame, state : State) : Crystal::ASTNode?
      return if state.exhausted? || @sanitizers.matches?(node, frame) || neutral?(node)
      return node if @sources.any?(&.matches?(node, frame))
      return node if state.accepts_handed_in? && @sources.any?(&.handed_in?(node, frame))

      state = state.deeper
      name = variable_name(node, frame)
      return trace_variable(node, name, frame, state) if name

      first_origin(children(node, frame, state), frame, state)
    end

    private def variable_name(node : Crystal::ASTNode, frame : Frame) : String?
      case node
      when Crystal::Var, Crystal::InstanceVar then node.name
      when Crystal::Call                      then frame.accessor_variable(node)
      end
    end

    private def trace_variable(node : Crystal::ASTNode, name : String, frame : Frame, state : State) : Crystal::ASTNode?
      binding = frame.lookup(name)
      return unless binding && state.visited.add?(binding)

      case binding.kind
      in .local?
        trace_assignments(binding, state)
      in .block_parameter?
        binding.owner.try { |owner| trace(owner, binding.frame.parent || binding.frame, state) }
      in .parameter?
        trace_assignments(binding, state) if @sources.any?(&.follows_overwrite?(node, binding))
      end
    end

    private def trace_assignments(binding : Binding, state : State) : Crystal::ASTNode?
      binding.assignments.each do |assignment|
        origin = trace(assignment.value, assignment.frame, state)
        return origin if origin
      end
    end

    def self.neutral?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::Call) && node.name.in?(NEUTRAL_METHODS)
    end

    private def neutral?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::Call) && node.name.in?(@neutral_methods)
    end

    private def first_origin(nodes : Array(Crystal::ASTNode), frame : Frame, state : State) : Crystal::ASTNode?
      nodes.each do |node|
        origin = trace(node, frame, state)
        return origin if origin
      end
    end

    private def children(node : Crystal::ASTNode, frame : Frame, state : State) : Array(Crystal::ASTNode)
      nodes = Array(Crystal::ASTNode).new
      case node
      when Crystal::Call                       then call_children(node, nodes, frame, state)
      when Crystal::Assign                     then nodes << node.value
      when Crystal::OpAssign                   then nodes << node.target << node.value
      when Crystal::StringInterpolation        then nodes.concat(node.expressions)
      when Crystal::RegexLiteral               then nodes << node.value
      when Crystal::Or, Crystal::And           then nodes << node.left << node.right
      when Crystal::Cast, Crystal::NilableCast then nodes << node.obj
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
      end
    end

    private def handler_children(node : Crystal::ExceptionHandler, nodes : Array(Crystal::ASTNode)) : Nil
      nodes << node.body
      node.rescues.try &.each { |rescue_node| nodes << rescue_node.body }
      node.else.try { |branch| nodes << branch }
    end

    private def call_children(call : Crystal::Call, nodes : Array(Crystal::ASTNode), frame : Frame, state : State) : Nil
      obj = call.obj
      nodes << obj if obj
      return unless carries_arguments?(call, frame, state)

      nodes.concat(call.args)
      call.named_args.try &.each { |argument| nodes << argument.value }
    end

    private def carries_arguments?(call : Crystal::Call, frame : Frame, state : State) : Bool
      return true if call.name.in?(@argument_methods) || stdlib_type?(call.obj, frame)

      state.through_call? && !call.name.in?(LOOKUP_METHODS)
    end

    private def stdlib_type?(obj : Crystal::ASTNode?, frame : Frame) : Bool
      return false unless obj.is_a?(Crystal::Path)

      names = frame.constants.canonical(obj) || obj.names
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
