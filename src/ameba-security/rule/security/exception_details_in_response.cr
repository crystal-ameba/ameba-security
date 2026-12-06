require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows sending exception details to the client.
  #
  # A backtrace in a response shows file paths, library versions and code
  # structure to anyone who can cause an error. A backtrace of a rescued
  # exception that reaches a response call has high confidence. A backtrace in a
  # hash or named tuple that is only serialised with `to_json`, or in a call with a
  # `backtrace:` argument, has medium confidence, because the rule does not see
  # where the text goes. The same holds for a write that stands under a condition
  # that involves neither the rescued exception nor request data: the program
  # decides when to send details and the rule cannot know what the switch means.
  # The message, `inspect` or `cause` of an exception caught by a catch-all
  # `rescue` has low confidence. Medium and low findings are reported only when
  # `MinConfidence` is lowered; with default settings only an unconditional
  # backtrace in a response is reported. Calls on `Log` (or a value from `Log.for`),
  # calls inside their blocks and writes to `STDERR` and `STDOUT` are logging and
  # are not reported. The response is found by type, position or name; the
  # response helpers of Kemal, Lucky, Amber, Marten, action-controller and Grip
  # are known, and project helpers go to `ExtraSinks`. The names in
  # `LoggerNames` are naming conventions that a project can change. The message
  # of a specific rescued error class is taken as written for the user by convention.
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
  #   ExtraSources: []
  #   LoggerNames: [logger, log]
  # ```
  #
  # Reference: [CWE-209](https://cwe.mitre.org/data/definitions/209.html)
  #
  # Docs: [Exception](https://crystal-lang.org/api/latest/Exception.html), [Log](https://crystal-lang.org/api/latest/Log.html), [HTTP::Server::Response](https://crystal-lang.org/api/latest/HTTP/Server/Response.html)
  class ExceptionDetailsInResponse < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows sending exception details to the client"
      extra_sinks [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
      logger_names %w[logger log], as: Array(String)
    end

    MSG_BACKTRACE  = "Exception backtrace is sent to the client; log it and return a generic message"
    MSG_SERIALISED = "Exception backtrace is serialised and may be sent to the client; log it and return a generic message"
    MSG_GUARDED    = "Exception backtrace is sent to the client when a setting allows it; log it and return a generic message"
    MSG_MESSAGE    = "Exception message may be sent to the client; return a generic message unless the text is written for users"
    MESSAGES       = {Confidence::High => MSG_BACKTRACE, Confidence::Medium => MSG_SERIALISED, Confidence::Low => MSG_MESSAGE}

    BACKTRACE_METHODS  = %w[backtrace backtrace? inspect_with_backtrace]
    MESSAGE_METHODS    = %w[message to_s inspect cause]
    WRITE_METHODS      = %w[print puts << write]
    RECEIVERLESS_SINKS = %w[halt halt! json raw_json html plain_text xml data send_text_response render respond respond_with]
    CONTEXT_SINKS      = %w[json html text xml halt halt!]
    OUTPUT_NAME        = "output"
    CAUSE_NAME         = "cause"
    SELF               = "self"
    BACKTRACE_ARGUMENT = "backtrace"
    JSON_METHOD        = "to_json"
    CATCH_ALL_TYPE     = "Exception"
    LOG_TYPE           = "Log"
    LOG_FACTORY        = "for"
    STANDARD_STREAMS   = %w[STDERR STDOUT]
    MAX_DEPTH          = 8

    @[YAML::Field(ignore: true)]
    @extra_sink_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    private enum SinkKind
      Response
      Serialised
      Argument
    end

    private record Handler, name : String, catch_all : Bool

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless handler = rescue_handler(frame)
      return if logging?(node, frame)
      return unless confidence = confidence_of(node, frame, handler)
      return if frame.ancestors.any? { |ancestor| ancestor.is_a?(Crystal::Call) && confidence_of(ancestor, frame, handler) }
      return if json_serialisation?(node) && frame.enclosing.last?.is_a?(Crystal::Assign)

      if confidence.high? && guarded?(node, frame, handler)
        report(source, node, MSG_GUARDED, Confidence::Medium)
      else
        report(source, node, MESSAGES[confidence], confidence)
      end
    end

    private def confidence_of(call : Crystal::Call, frame : Flow::Frame, handler : Handler) : Confidence?
      return unless kind = sink_kind(call, frame)

      values = sink_values(call, frame, kind)
      return if values.empty?
      return backtrace_confidence(kind) if values.any? { |value| reaches?(value, frame, handler, BACKTRACE_METHODS, 0) }
      return if kind.argument? || !handler.catch_all

      Confidence::Low if values.any? { |value| reaches?(value, frame, handler, MESSAGE_METHODS, 0) }
    end

    private def backtrace_confidence(kind : SinkKind) : Confidence
      kind.response? ? Confidence::High : Confidence::Medium
    end

    private def sink_kind(call : Crystal::Call, frame : Flow::Frame) : SinkKind?
      return SinkKind::Response if response_sink?(call, frame)
      return SinkKind::Serialised if json_serialisation?(call)

      SinkKind::Argument if backtrace_argument(call)
    end

    private def rescue_handler(frame : Flow::Frame) : Handler?
      rescued = frame.ancestors.reverse.find { |node| node.is_a?(Crystal::Rescue) && node.name }
      return unless rescued.is_a?(Crystal::Rescue)
      return unless name = rescued.name

      Handler.new(name, catch_all?(rescued, frame))
    end

    private def catch_all?(rescued : Crystal::Rescue, frame : Flow::Frame) : Bool
      types = rescued.types
      return true if types.nil? || types.empty?

      types.any? { |type| Flow.constant_named?(type, CATCH_ALL_TYPE, frame) }
    end

    private def sink_values(call : Crystal::Call, frame : Flow::Frame, kind : SinkKind) : Array(Crystal::ASTNode)
      case kind
      in .response?   then call_values(call)
      in .serialised? then json_values(call, frame)
      in .argument?   then [backtrace_argument(call).as(Crystal::NamedArgument).value] of Crystal::ASTNode
      end
    end

    private def backtrace_argument(call : Crystal::Call) : Crystal::NamedArgument?
      call.named_args.try(&.find { |argument| argument.name == BACKTRACE_ARGUMENT })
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

    private def response_sink?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return true if extra_sink_patterns.matches?(call, frame)

      receiver = call.obj
      return call.name.in?(RECEIVERLESS_SINKS) if receiver.nil? || self_receiver?(receiver)
      return call.name.in?(CONTEXT_SINKS) if Flow::Roots.context?(receiver, frame)

      call.name.in?(WRITE_METHODS) && response_output?(receiver, frame)
    end

    private def self_receiver?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::Var) && node.name == SELF
    end

    private def response_output?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return true if Flow::Roots.response?(node, frame)

      node.is_a?(Crystal::Call) && node.name == OUTPUT_NAME && !node.obj.nil? && Flow::Roots.response?(node.obj.as(Crystal::ASTNode), frame)
    end

    private def logging?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return true if log_call?(call, frame)

      frame.ancestors.any? { |ancestor| ancestor.is_a?(Crystal::Call) && log_call?(ancestor, frame) }
    end

    private def log_call?(call : Crystal::Call, frame : Flow::Frame) : Bool
      receiver = call.obj
      return false unless receiver

      log_value?(receiver, frame, 0) || standard_stream?(receiver, frame) || conventional_logger?(receiver)
    end

    private def log_value?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH

      case node
      when Crystal::Path
        resolved = frame.constants.resolve(node)
        Flow.constant_named?(node, LOG_TYPE, frame) || (!resolved.same?(node) && log_value?(resolved, frame, depth + 1))
      when Crystal::Call
        node.name == LOG_FACTORY && Flow.constant_named?(node.obj, LOG_TYPE, frame)
      when Crystal::Var, Crystal::InstanceVar
        assignments = frame.lookup(node.name).try(&.assignments) || Array(Flow::Assignment).new
        !assignments.empty? && assignments.all? { |assignment| log_value?(assignment.value, assignment.frame, depth + 1) }
      else
        false
      end
    end

    private def standard_stream?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      STANDARD_STREAMS.any? { |name| Flow.constant_named?(node, name, frame) }
    end

    private def conventional_logger?(node : Crystal::ASTNode) : Bool
      case node
      when Crystal::Var, Crystal::InstanceVar then logger_names.includes?(node.name.lchop('@'))
      when Crystal::Call                      then node.obj.nil? && logger_names.includes?(node.name)
      else
        false
      end
    end

    private def reaches?(node : Crystal::ASTNode, frame : Flow::Frame, handler : Handler, methods : Array(String), depth : Int32) : Bool
      return false if depth > MAX_DEPTH

      case node
      when Crystal::Call
        return false if Flow::Tracer.neutral?(node)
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
      methods == MESSAGE_METHODS && exception_root?(piece, handler)
    end

    private def exception_member?(call : Crystal::Call, handler : Handler, methods : Array(String)) : Bool
      receiver = call.obj
      !receiver.nil? && exception_root?(receiver, handler) && call.name.in?(methods)
    end

    private def exception_root?(node : Crystal::ASTNode, handler : Handler) : Bool
      case node
      when Crystal::Var  then node.name == handler.name
      when Crystal::Call then node.name == CAUSE_NAME && node.args.empty? && !node.obj.nil? && exception_root?(node.obj.as(Crystal::ASTNode), handler)
      else
        false
      end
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

    private def guarded?(call : Crystal::Call, frame : Flow::Frame, handler : Handler) : Bool
      frame.ancestors.any? do |node|
        condition = condition_of(node, call)
        !condition.nil? && !related?(condition, frame, handler)
      end
    end

    private def condition_of(node : Crystal::ASTNode, call : Crystal::Call) : Crystal::ASTNode?
      condition = case node
                  when Crystal::If, Crystal::Unless then node.cond
                  when Crystal::And, Crystal::Or    then node.left
                  end
      condition if condition && !within?(condition, call)
    end

    private def within?(condition : Crystal::ASTNode, call : Crystal::Call) : Bool
      first = condition.location
      last = condition.end_location
      position = call.location
      return false unless first && last && position

      {first.line_number, first.column_number} <= {position.line_number, position.column_number} <= {last.line_number, last.column_number}
    end

    private def related?(condition : Crystal::ASTNode, frame : Flow::Frame, handler : Handler) : Bool
      finder = RelatedFinder.new(handler.name, tracer, frame)
      condition.accept(finder)
      finder.found?
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource)
    end

    private def extra_sink_patterns : Flow::CallPatternSet
      @extra_sink_patterns ||= Flow::CallPatternSet.from_config(extra_sinks)
    end

    private class RelatedFinder < Crystal::Visitor
      getter? found = false

      def initialize(@name : String, @tracer : Flow::Tracer, @frame : Flow::Frame)
      end

      def visit(node : Crystal::Var)
        @found ||= node.name == @name || !@tracer.origin(node, @frame).nil?
        !@found
      end

      def visit(node : Crystal::Call)
        @found ||= !@tracer.origin(node, @frame).nil?
        !@found
      end

      def visit(node : Crystal::ASTNode)
        !@found
      end
    end
  end
end
