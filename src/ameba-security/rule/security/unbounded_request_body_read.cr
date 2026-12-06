module Ameba::Rule::Security
  # A rule that disallows reading a request body into memory without a size limit.
  #
  # One large request can then use up the memory of the process. A full read
  # (`gets_to_end`, `getb_to_end`, `IO.copy` without a limit argument) of the
  # request body is reported. A body wrapped in `IO::Sized` is accepted. A
  # comparison of the declared content length before the read lowers the
  # level by one step only, because a chunked body has no usable length.
  # Parsers that read the body themselves (`JSON.parse(body)`, `from_json`)
  # are not reported, since the server has no size limit for bodies and that
  # would mark nearly every handler.
  #
  # This is an audit rule: it reports nothing with default settings.
  # `MinConfidence: Medium` shows its reports, `MinConfidence: Low` also the
  # reads after a length check.
  #
  # For example, this is considered invalid:
  #
  # ```
  # payload = env.request.body.not_nil!.gets_to_end
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # payload = IO::Sized.new(env.request.body.not_nil!, MAX_BODY).gets_to_end
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/UnboundedRequestBodyRead:
  #   Enabled: true
  #   MinConfidence: Medium
  #   SizeLimiters:
  #     - IO::Sized
  # ```
  #
  # Reference: [CWE-770](https://cwe.mitre.org/data/definitions/770.html)
  class UnboundedRequestBodyRead < Base
    properties do
      since_version "0.1.0"
      description "Disallows reading a request body without a size limit"
      size_limiters ["IO::Sized"], as: Array(String)
    end

    MSG         = "Request body is read without a size limit; wrap it in `IO::Sized` or check the length first"
    CHECKED_MSG = "Request body is read after a length check, which a chunked body bypasses; wrap it in `IO::Sized`"

    FULL_READS         = %w[gets_to_end getb_to_end]
    COPY_CALL          = Flow::CallPattern.parse("IO.copy")
    COPY_ARGUMENTS     = 2
    LIMIT_ARGUMENT     = "limit"
    PASS_THROUGH       = %w[not_nil! try]
    LENGTH_COMPARISONS = %w[< > <= >=]
    LENGTH_METHOD      = "content_length"
    LENGTH_HEADER      = /\Acontent-length\z/i
    BODY_METHOD        = "body"

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless full_read?(node, frame)

      if length_checked?(node, frame)
        report(source, node, CHECKED_MSG, Confidence::Low)
      else
        report(source, node, MSG, Confidence::Medium)
      end
    end

    private def full_read?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return request_body?(call.obj, frame) if call.name.in?(FULL_READS)
      return false unless COPY_CALL.matches?(call, frame)

      unlimited_copy?(call) && request_body?(call.args.first, frame)
    end

    private def unlimited_copy?(call : Crystal::Call) : Bool
      limited = call.named_args.try(&.any?(&.name.== LIMIT_ARGUMENT)) || false
      call.args.size == COPY_ARGUMENTS && !limited
    end

    private def request_body?(node : Crystal::ASTNode?, frame : Flow::Frame, visited : Set(Flow::Binding) = Set(Flow::Binding).new) : Bool
      case node
      when Crystal::Call                       then request_body_call?(node, frame, visited)
      when Crystal::Var                        then request_body_variable?(node, frame, visited)
      when Crystal::Cast, Crystal::NilableCast then request_body?(node.obj, frame, visited)
      else                                          false
      end
    end

    private def request_body_call?(call : Crystal::Call, frame : Flow::Frame, visited : Set(Flow::Binding)) : Bool
      return request_body?(call.obj, frame, visited) if call.name.in?(PASS_THROUGH)

      obj = call.obj
      call.name == BODY_METHOD && !obj.nil? && Flow::Roots.request?(obj, frame)
    end

    private def request_body_variable?(variable : Crystal::Var, frame : Flow::Frame, visited : Set(Flow::Binding)) : Bool
      return false unless binding = frame.lookup(variable.name)
      return false unless visited.add?(binding)
      return request_body?(binding.owner, frame, visited) if binding.kind.block_parameter?
      return false if binding.assignments.any? { |assignment| limiter?(assignment.value, assignment.frame) }

      binding.assignments.any? { |assignment| request_body?(assignment.value, assignment.frame, visited) }
    end

    private def limiter?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless node.is_a?(Crystal::Call) && node.name == "new"

      size_limiters.any? { |limiter| Flow.constant_named?(node.obj, limiter, frame) }
    end

    private def length_checked?(read : Crystal::Call, frame : Flow::Frame) : Bool
      finder = LengthCheckFinder.new(read)
      frame.unit.node.accept(finder)
      finder.found?
    end

    private class LengthCheckFinder < Crystal::Visitor
      getter? found = false

      @guarding = 0

      def initialize(@read : Crystal::Call)
      end

      def visit(node : Crystal::Call)
        @found = true if length_comparison?(node) && (@guarding > 0 || before_read?(node))
        true
      end

      def visit(node : Crystal::If | Crystal::Unless)
        return true unless guards_read?(node)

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

      private def length_comparison?(call : Crystal::Call) : Bool
        return false unless call.name.in?(LENGTH_COMPARISONS)

        operands = [call.obj] + call.args
        operands.any? { |operand| operand && length_value?(operand) }
      end

      private def length_value?(node : Crystal::ASTNode) : Bool
        finder = LengthValueFinder.new
        node.accept(finder)
        finder.found?
      end

      private def before_read?(node : Crystal::ASTNode) : Bool
        location = node.location
        limit = @read.location
        return true unless location && limit

        position(location) < position(limit)
      end

      private def guards_read?(node : Crystal::If | Crystal::Unless) : Bool
        limit = @read.location
        first = node.then.location
        last = node.then.end_location
        return false unless limit && first && last

        position(first) <= position(limit) <= position(last)
      end

      private def position(location : Crystal::Location) : {Int32, Int32}
        {location.line_number, location.column_number}
      end
    end

    private class LengthValueFinder < Crystal::Visitor
      getter? found = false

      def visit(node : Crystal::Call)
        @found ||= node.name == LENGTH_METHOD
        !@found
      end

      def visit(node : Crystal::StringLiteral)
        @found ||= node.value.matches?(LENGTH_HEADER)
        !@found
      end

      def visit(node : Crystal::ASTNode)
        !@found
      end
    end
  end
end
