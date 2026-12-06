module Ameba::Rule::Security
  # A rule that disallows reading a request body into memory without a size limit.
  #
  # One large request can then use up the memory of the process. A full read
  # of the body is accepted when the body is wrapped in a size limiter, or when
  # the method checks the declared content length first.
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

    MSG = "Request body is read without a size limit; wrap it in `IO::Sized` or check the length first"

    FULL_READS          = %w[gets_to_end getb_to_end]
    PASS_THROUGH        = %w[not_nil! try]
    LENGTH_CHECKS       = /content[-_]length/i
    REQUEST_METHOD      = "request"
    BODY_METHOD         = "body"
    SHORTHAND_PARAMETER = "__arg"

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless node.name.in?(FULL_READS)
      return unless request_body?(node.obj, frame)
      return if length_checked?(frame)

      report(source, node, MSG, Confidence::Medium)
    end

    private def request_body?(node : Crystal::ASTNode?, frame : Flow::Frame) : Bool
      case node
      when Crystal::Call then request_body_call?(node, frame)
      when Crystal::Var  then request_body_variable?(node, frame)
      else                    false
      end
    end

    private def request_body_call?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return request_body?(call.obj, frame) if call.name.in?(PASS_THROUGH)

      call.name == BODY_METHOD && request_call?(call.obj)
    end

    private def request_call?(node : Crystal::ASTNode?) : Bool
      node.is_a?(Crystal::Call) && node.name == REQUEST_METHOD
    end

    private def request_body_variable?(variable : Crystal::Var, frame : Flow::Frame) : Bool
      return request_body?(shorthand_owner(frame), frame) if variable.name.starts_with?(SHORTHAND_PARAMETER)
      return false unless binding = frame.lookup(variable.name)
      return request_body?(binding.owner, frame) if binding.kind.block_parameter?
      return false if binding.assignments.any? { |assignment| limiter?(assignment.value) }

      binding.assignments.any? { |assignment| request_body?(assignment.value, assignment.frame) }
    end

    private def shorthand_owner(frame : Flow::Frame) : Crystal::ASTNode?
      return unless frame.node.is_a?(Crystal::Block)

      frame.parent.try(&.enclosing.last?)
    end

    private def limiter?(node : Crystal::ASTNode) : Bool
      return false unless node.is_a?(Crystal::Call) && node.obj.is_a?(Crystal::Path)

      path = node.obj.as(Crystal::Path).names.join("::")
      size_limiters.any? { |limiter| path.ends_with?(limiter) }
    end

    private def length_checked?(frame : Flow::Frame) : Bool
      LENGTH_CHECKS.matches?(frame.root.node.to_s)
    end
  end
end
