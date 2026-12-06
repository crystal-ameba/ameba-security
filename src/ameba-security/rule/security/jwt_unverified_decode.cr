module Ameba::Rule::Security
  # A rule that disallows decoding tokens without pinning the algorithm or
  # with verification turned off.
  #
  # The caller must decide which algorithm is accepted, and the signature
  # check must stay on. Otherwise the token itself or a default decides how
  # it is trusted, and forged claims can be accepted.
  #
  # For example, this is considered invalid:
  #
  # ```
  # JWT.decode(token)
  # JWT.decode(token, key, verify: false)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # JWT.decode(token, key, JWT::Algorithm::HS256)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/JwtUnverifiedDecode:
  #   Enabled: true
  #   MinConfidence: High
  #   Receivers: [JWT]
  # ```
  #
  # Reference: [CWE-347](https://cwe.mitre.org/data/definitions/347.html)
  class JwtUnverifiedDecode < Base
    properties do
      since_version "0.1.0"
      description "Disallows decoding tokens without a pinned algorithm or with verification off"
      receivers ["JWT"] of String, as: Array(String)
    end

    MSG_NO_ALGORITHM = "Token is decoded without a pinned algorithm; pass the expected algorithm"
    MSG_NO_VERIFY    = "Token signature is not verified here; do not trust its claims"
    MSG_NO_VALIDATE  = "Token claims such as expiry are not validated here"

    DECODE                     = "decode"
    ALGORITHM                  = "algorithm"
    VERIFY                     = "verify"
    VALIDATE                   = "validate"
    ALGORITHM_INDEX_WITH_KEY   = 2
    ALGORITHM_INDEX_WITH_BLOCK = 1

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless decode?(node)

      message, confidence = finding(node, frame)
      report(source, node, message, confidence) if message
    end

    private def finding(call : Crystal::Call, frame : Flow::Frame) : {String?, Confidence}
      case
      when disabled?(call, VERIFY)   then {MSG_NO_VERIFY, verify_confidence(call, frame)}
      when !algorithm?(call)         then {MSG_NO_ALGORITHM, Confidence::High}
      when disabled?(call, VALIDATE) then {MSG_NO_VALIDATE, Confidence::Low}
      else                                {nil, Confidence::Low}
      end
    end

    private def decode?(call : Crystal::Call) : Bool
      return false unless call.name == DECODE

      obj = call.obj
      obj.is_a?(Crystal::Path) && receivers.includes?(obj.names.join("::"))
    end

    private def algorithm?(call : Crystal::Call) : Bool
      call.args.size > algorithm_index(call) || !named(call, ALGORITHM).nil?
    end

    private def algorithm_index(call : Crystal::Call) : Int32
      call.block || call.block_arg ? ALGORITHM_INDEX_WITH_BLOCK : ALGORITHM_INDEX_WITH_KEY
    end

    private def disabled?(call : Crystal::Call, name : String) : Bool
      value = named(call, name).try(&.value)
      value.is_a?(Crystal::BoolLiteral) && !value.value
    end

    private def named(call : Crystal::Call, name : String) : Crystal::NamedArgument?
      call.named_args.try(&.find(&.name.== name))
    end

    private def verify_confidence(call : Crystal::Call, frame : Flow::Frame) : Confidence
      sibling_verifies?(call, frame) ? Confidence::Low : Confidence::Medium
    end

    private def sibling_verifies?(call : Crystal::Call, frame : Flow::Frame) : Bool
      collector = DecodeCollector.new
      frame.root.node.accept(collector)
      collector.calls.any? { |other| !other.same?(call) && decode?(other) && !disabled?(other, VERIFY) }
    end

    private class DecodeCollector < Crystal::Visitor
      getter calls = Array(Crystal::Call).new

      def visit(node : Crystal::Call)
        @calls << node if node.name == DECODE
        true
      end

      def visit(node : Crystal::ASTNode)
        true
      end
    end
  end
end
