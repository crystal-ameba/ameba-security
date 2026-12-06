module Ameba::Rule::Security
  # A rule that disallows sending exception details to the client.
  #
  # A backtrace in a response shows file paths, library versions and code
  # structure to anyone who can cause an error. A backtrace of a rescued
  # exception that reaches the response has high confidence. A backtrace in a
  # hash or named tuple that is only serialised with `to_json` has medium
  # confidence, because the rule does not see where the text goes. The message
  # of an exception caught by a catch-all `rescue` has low confidence. Medium
  # and low findings are reported only when `MinConfidence` is lowered. Code
  # under a development guard, log calls and messages of typed rescues are not
  # reported.
  #
  # For example, this is considered invalid:
  #
  # ```
  # begin
  #   process(request)
  # rescue ex
  #   response.print(ex.inspect_with_backtrace)
  #   error_report(500, ex.message, backtrace: ex.backtrace)
  # end
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # begin
  #   process(request)
  # rescue ex
  #   Log.error(exception: ex) { "Request failed" }
  #   response.print("Internal server error")
  # end
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/ExceptionDetailsInResponse:
  #   Enabled: true
  #   MinConfidence: High
  #   ExtraSinks: []
  #   DevelopmentGuards:
  #     - development?
  #     - production?
  #     - debug?
  #     - show_exceptions
  # ```
  #
  # Reference: [CWE-209](https://cwe.mitre.org/data/definitions/209.html)
  class ExceptionDetailsInResponse < Base
    properties do
      since_version "0.1.0"
      description "Disallows sending exception details to the client"
      extra_sinks [] of String, as: Array(String)
      development_guards %w[development? production? debug? show_exceptions], as: Array(String)
    end

    MSG_BACKTRACE  = "Exception backtrace is sent to the client; log it and return a generic message"
    MSG_SERIALISED = "Exception backtrace is serialised and may be sent to the client; log it and return a generic message"
    MSG_MESSAGE    = "Exception message may be sent to the client; return a generic message unless the text is written for users"
    MESSAGES       = {Confidence::High => MSG_BACKTRACE, Confidence::Medium => MSG_SERIALISED, Confidence::Low => MSG_MESSAGE}

    BACKTRACE_METHODS  = %w[backtrace backtrace? inspect_with_backtrace]
    MESSAGE_METHODS    = %w[message to_s]
    WRITE_METHODS      = %w[print puts << write]
    RESPONSE_NAME      = "response"
    OUTPUT_NAME        = "output"
    HALT_NAME          = "halt"
    RENDER_PREFIX      = "render"
    BACKTRACE_ARGUMENT = "backtrace"
    JSON_METHOD        = "to_json"
    CATCH_ALL_TYPE     = "Exception"
    ENVIRONMENT_NAMES  = %w[development production]
    LOG_RECEIVER       = /\b(Log|log|logger|STDERR|STDOUT)\b/
    MAX_DEPTH          = 8

    @[YAML::Field(ignore: true)]
    @extra_sink_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @guard_names : Set(String)?

    private record Handler, name : String, catch_all : Bool

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless handler = rescue_handler(frame)
      return if guarded?(frame)
      return unless confidence = confidence_of(node, frame, handler)
      return if frame.ancestors.any? { |ancestor| ancestor.is_a?(Crystal::Call) && confidence_of(ancestor, frame, handler) }
      return if json_serialisation?(node) && frame.enclosing.last?.is_a?(Crystal::Assign)

      report(source, node, MESSAGES[confidence], confidence)
    end

    private def confidence_of(call : Crystal::Call, frame : Flow::Frame, handler : Handler) : Confidence?
      values = sink_values(call, frame)
      return if values.empty?
      return backtrace_confidence(call) if values.any? { |value| reaches?(value, frame, handler, BACKTRACE_METHODS, 0) }
      return unless handler.catch_all && message_sink?(call)

      Confidence::Low if values.any? { |value| reaches?(value, frame, handler, MESSAGE_METHODS, 0) }
    end

    private def backtrace_confidence(call : Crystal::Call) : Confidence
      serialised_only?(call) ? Confidence::Medium : Confidence::High
    end

    private def serialised_only?(call : Crystal::Call) : Bool
      json_serialisation?(call) && !response_sink?(call)
    end

    private def rescue_handler(frame : Flow::Frame) : Handler?
      rescued = frame.ancestors.reverse.find { |node| node.is_a?(Crystal::Rescue) && node.name }
      return unless rescued.is_a?(Crystal::Rescue)
      return unless name = rescued.name

      Handler.new(name, catch_all?(rescued))
    end

    private def catch_all?(rescued : Crystal::Rescue) : Bool
      types = rescued.types
      return true if types.nil? || types.empty?

      types.any? { |type| type.is_a?(Crystal::Path) && type.names.last == CATCH_ALL_TYPE }
    end

    private def sink_values(call : Crystal::Call, frame : Flow::Frame) : Array(Crystal::ASTNode)
      return call_values(call) if response_sink?(call)
      return json_values(call, frame) if json_serialisation?(call)

      backtrace_argument = call.named_args.try(&.find { |argument| argument.name == BACKTRACE_ARGUMENT })
      return Array(Crystal::ASTNode).new if backtrace_argument.nil? || logging?(call)

      [backtrace_argument.value] of Crystal::ASTNode
    end

    private def call_values(call : Crystal::Call) : Array(Crystal::ASTNode)
      values = call.args.dup.map(&.as(Crystal::ASTNode))
      call.named_args.try(&.each { |argument| values << argument.value })
      values
    end

    private def json_values(call : Crystal::Call, frame : Flow::Frame) : Array(Crystal::ASTNode)
      receiver = call.obj
      return Array(Crystal::ASTNode).new unless receiver && literal_structure?(receiver, frame, 0)

      [receiver] of Crystal::ASTNode
    end

    private def json_serialisation?(call : Crystal::Call) : Bool
      call.name == JSON_METHOD && !call.obj.nil?
    end

    private def literal_structure?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH
      return true if node.is_a?(Crystal::HashLiteral | Crystal::NamedTupleLiteral)
      return false unless node.is_a?(Crystal::Var)

      assignments = frame.lookup(node.name).try(&.assignments) || Array(Flow::Assignment).new
      assignments.any? { |assignment| literal_structure?(assignment.value, assignment.frame, depth + 1) }
    end

    private def message_sink?(call : Crystal::Call) : Bool
      response_sink?(call) || json_serialisation?(call)
    end

    private def response_sink?(call : Crystal::Call) : Bool
      return true if call.name == HALT_NAME || call.name.starts_with?(RENDER_PREFIX)
      return true if call.name.in?(WRITE_METHODS) && response_object?(call.obj)

      extra_sink_patterns.matches?(call)
    end

    private def response_object?(node : Crystal::ASTNode?) : Bool
      case node
      when Crystal::Var  then node.name == RESPONSE_NAME
      when Crystal::Call then node.name == RESPONSE_NAME || (node.name == OUTPUT_NAME && response_object?(node.obj))
      else
        false
      end
    end

    private def logging?(call : Crystal::Call) : Bool
      LOG_RECEIVER.matches?(call.obj.to_s)
    end

    private def reaches?(node : Crystal::ASTNode, frame : Flow::Frame, handler : Handler, methods : Array(String), depth : Int32) : Bool
      return false if depth > MAX_DEPTH

      case node
      when Crystal::Call
        return true if exception_member?(node, handler, methods)

        children(node).any? { |child| reaches?(child, frame, handler, methods, depth + 1) }
      when Crystal::Var
        variable_reaches?(node, frame, handler, methods, depth)
      when Crystal::StringInterpolation
        node.expressions.any? { |piece| interpolated?(piece, handler, methods) || reaches?(piece, frame, handler, methods, depth + 1) }
      else
        children(node).any? { |child| reaches?(child, frame, handler, methods, depth + 1) }
      end
    end

    private def interpolated?(piece : Crystal::ASTNode, handler : Handler, methods : Array(String)) : Bool
      methods == MESSAGE_METHODS && piece.is_a?(Crystal::Var) && piece.name == handler.name
    end

    private def exception_member?(call : Crystal::Call, handler : Handler, methods : Array(String)) : Bool
      receiver = call.obj
      receiver.is_a?(Crystal::Var) && receiver.name == handler.name && call.name.in?(methods)
    end

    private def variable_reaches?(variable : Crystal::Var, frame : Flow::Frame, handler : Handler, methods : Array(String), depth : Int32) : Bool
      return false if variable.name == handler.name

      assignments = frame.lookup(variable.name).try(&.assignments) || Array(Flow::Assignment).new
      assignments.any? { |assignment| reaches?(assignment.value, assignment.frame, handler, methods, depth + 1) }
    end

    private def children(node : Crystal::ASTNode) : Array(Crystal::ASTNode)
      case node
      when Crystal::Call
        values = call_values(node)
        node.obj.try { |receiver| values << receiver }
        values
      when Crystal::Or, Crystal::And           then [node.left, node.right] of Crystal::ASTNode
      when Crystal::If                         then [node.then, node.else] of Crystal::ASTNode
      when Crystal::Expressions                then node.expressions.map(&.as(Crystal::ASTNode))
      when Crystal::ArrayLiteral               then node.elements.map(&.as(Crystal::ASTNode))
      when Crystal::HashLiteral                then node.entries.map(&.value.as(Crystal::ASTNode))
      when Crystal::NamedTupleLiteral          then node.entries.map(&.value.as(Crystal::ASTNode))
      when Crystal::Splat                      then [node.exp] of Crystal::ASTNode
      when Crystal::Cast, Crystal::NilableCast then [node.obj] of Crystal::ASTNode
      else
        Array(Crystal::ASTNode).new
      end
    end

    private def guarded?(frame : Flow::Frame) : Bool
      frame.ancestors.any? do |node|
        condition = condition_of(node)
        !condition.nil? && mentions_guard?(condition)
      end
    end

    private def condition_of(node : Crystal::ASTNode) : Crystal::ASTNode?
      case node
      when Crystal::If, Crystal::Unless then node.cond
      when Crystal::And, Crystal::Or    then node.left
      end
    end

    private def mentions_guard?(condition : Crystal::ASTNode) : Bool
      found = false
      condition.accept(GuardFinder.new(guard_names) { found = true })
      found
    end

    private def guard_names : Set(String)
      @guard_names ||= development_guards.to_set
    end

    private def extra_sink_patterns : Flow::CallPatternSet
      @extra_sink_patterns ||= Flow::CallPatternSet.from_config(extra_sinks)
    end

    private class GuardFinder < Crystal::Visitor
      def initialize(@names : Set(String), &@found : ->)
      end

      def visit(node : Crystal::Call)
        @found.call if @names.includes?(node.name)
        true
      end

      def visit(node : Crystal::Var)
        @found.call if @names.includes?(node.name)
        true
      end

      def visit(node : Crystal::InstanceVar)
        @found.call if @names.includes?(node.name.lstrip('@'))
        true
      end

      def visit(node : Crystal::StringLiteral)
        @found.call if node.value.in?(ENVIRONMENT_NAMES)
        true
      end

      def visit(node : Crystal::ASTNode)
        true
      end
    end
  end
end
