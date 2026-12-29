require "../../support/request_data"

module Ameba::Rule::Security
  # A rule that disallows decoding tokens without pinning the algorithm or
  # with verification turned off.
  #
  # Without an algorithm, `JWT.decode` uses `Algorithm::None`, which accepts a
  # token that carries no signature.
  #
  # - High: no algorithm, `JWT::Algorithm::None` or a literal `verify: false`.
  # - Medium: the call keeps only the header (`JWT.decode(...)[1]`), another
  #   `JWT.decode` of the same class, struct or module verifies and names its
  #   algorithm, or the token is an `id_token` that did not arrive in the
  #   request.
  # - Low: the same token is also verified in the same method, the call has a
  #   splat, `verify` is not a literal, or `validate` is turned off.
  #
  # A `JWT.decode` that the project declares itself is not reported.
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
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-347](https://cwe.mitre.org/data/definitions/347.html)
  class JwtUnverifiedDecode < Base
    include Support::RequestData

    properties do
      since_version "0.1.0"
      description "Disallows decoding tokens without a pinned algorithm or with verification off"
      min_confidence :high, as: Confidence
      receivers ["JWT"] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    MSG_NO_ALGORITHM = "Token is decoded without a pinned algorithm; pass the expected algorithm"
    MSG_NO_VERIFY    = "Token signature is not verified here; do not trust its claims"
    MSG_NO_VALIDATE  = "Token claims such as expiry are not validated here"
    MSG_UNSIGNED     = "Token is decoded with `Algorithm::None`, which accepts an unsigned token; pass the expected algorithm"
    MSG_UNKNOWN      = "Token may be decoded without a pinned algorithm; check the arguments of this call"
    MSG_MAY_SKIP     = "Token signature may not be verified here; `verify` is not a literal"

    DECODE                     = "decode"
    ALGORITHM                  = "algorithm"
    VERIFY                     = "verify"
    VALIDATE                   = "validate"
    ALGORITHM_NONE             = "Algorithm::None"
    ALGORITHM_INDEX_WITH_KEY   = 2
    ALGORITHM_INDEX_WITH_BLOCK = 1
    OPTION_OFFSETS             = {VERIFY => 1, VALIDATE => 2}
    TOKEN                      = "token"
    KEY_SET_VALIDATE           = "validate"
    HEADER_INDEX               = "1"
    UNUSED_PREFIX              = "_"
    ID_TOKEN                   = "id_token"
    INDEX_METHODS              = %w[[] []? fetch]
    CONVERSIONS                = %w[to_s as_s not_nil!]
    MAX_DEPTH                  = 8

    @[YAML::Field(ignore: true)]
    private getter tracer : Flow::Tracer { Flow::Tracer.new(request_sources) }

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless decode?(node, frame)
      return if declarations(source).methods(node, frame).present?

      message, confidence = finding(source, node, frame)
      report(source, node, message, confidence) if message
    end

    private def finding(source : Source, call : Crystal::Call, frame : Flow::Frame) : {String?, Confidence}
      case
      when disabled?(call, VERIFY)   then {MSG_NO_VERIFY, verify_confidence(source, call, frame)}
      when unsigned?(call, frame)    then {MSG_UNSIGNED, Confidence::High}
      when !algorithm?(call)         then missing_algorithm(call)
      when variable?(call, VERIFY)   then {MSG_MAY_SKIP, Confidence::Low}
      when disabled?(call, VALIDATE) then {MSG_NO_VALIDATE, Confidence::Low}
      else                                {nil, Confidence::Low}
      end
    end

    private def missing_algorithm(call : Crystal::Call) : {String?, Confidence}
      splat?(call) ? {MSG_UNKNOWN, Confidence::Low} : {MSG_NO_ALGORITHM, Confidence::High}
    end

    private def decode?(call : Crystal::Call, frame : Flow::Frame) : Bool
      call.name == DECODE && receivers.any? { |receiver| Flow.constant_named?(call.obj, receiver, frame) }
    end

    private def algorithm?(call : Crystal::Call) : Bool
      call.args.size > algorithm_index(call) || !named(call, ALGORITHM).nil?
    end

    private def algorithm_argument(call : Crystal::Call) : Crystal::ASTNode?
      named(call, ALGORITHM).try(&.value) || call.args[algorithm_index(call)]?
    end

    private def algorithm_index(call : Crystal::Call) : Int32
      call.block || call.block_arg ? ALGORITHM_INDEX_WITH_BLOCK : ALGORITHM_INDEX_WITH_KEY
    end

    private def unsigned?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return false unless argument = algorithm_argument(call)

      receivers.any? { |receiver| Flow.constant_named?(argument, "#{receiver}::#{ALGORITHM_NONE}", frame) }
    end

    private def splat?(call : Crystal::Call) : Bool
      call.args.any? { |argument| argument.is_a?(Crystal::Splat | Crystal::DoubleSplat) }
    end

    private def disabled?(call : Crystal::Call, name : String) : Bool
      value = option(call, name)
      value.is_a?(Crystal::BoolLiteral) && !value.value
    end

    private def variable?(call : Crystal::Call, name : String) : Bool
      value = option(call, name)
      !value.nil? && !value.is_a?(Crystal::BoolLiteral)
    end

    private def option(call : Crystal::Call, name : String) : Crystal::ASTNode?
      named(call, name).try(&.value) || positional(call, algorithm_index(call) + OPTION_OFFSETS[name])
    end

    private def positional(call : Crystal::Call, index : Int32) : Crystal::ASTNode?
      call.args[index]? unless splat?(call)
    end

    private def named(call : Crystal::Call, name : String) : Crystal::NamedArgument?
      call.named_args.try(&.find(&.name.== name))
    end

    private def verify_confidence(source : Source, call : Crystal::Call, frame : Flow::Frame) : Confidence
      case
      when sibling_verifies?(source, call, frame) then Confidence::Low
      when header_only?(call, frame)              then Confidence::Medium
      when provider_id_token?(call, frame)        then Confidence::Medium
      when type_verifies?(source, call, frame)    then Confidence::Medium
      else                                             Confidence::High
      end
    end

    # The claims are dropped, so nothing can trust them.
    # An `id_token` that did not arrive in the request came from the provider's
    # token endpoint, over a connection to the issuer itself.
    private def provider_id_token?(call : Crystal::Call, frame : Flow::Frame) : Bool
      token = token_argument(call) || return false
      id_token?(token, frame, 0) && tracer.reach(token, frame).try(&.direct) != true
    end

    private def id_token?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH

      case node
      when Crystal::InstanceVar then node.name.lchop('@') == ID_TOKEN
      when Crystal::Var
        node.name == ID_TOKEN || frame.assignments(node.name).any? { |assignment| id_token?(assignment.value, assignment.frame, depth + 1) }
      when Crystal::Call then id_token_read?(node, frame, depth)
      else                    false
      end
    end

    private def id_token_read?(call : Crystal::Call, frame : Flow::Frame, depth : Int32) : Bool
      receiver = call.obj
      return id_token?(receiver, frame, depth + 1) if receiver && call.name.in?(CONVERSIONS)
      return call.name == ID_TOKEN unless call.name.in?(INDEX_METHODS)

      key = call.args.first?
      (key.is_a?(Crystal::StringLiteral) || key.is_a?(Crystal::SymbolLiteral)) && key.value == ID_TOKEN
    end

    private def header_only?(call : Crystal::Call, frame : Flow::Frame) : Bool
      Flow::NodeFinder.found_in?(frame.unit.node) do |node|
        case node
        when Crystal::Call        then node.name == "[]" && node.obj.same?(call) && header_index?(node.args)
        when Crystal::MultiAssign then node.values.size == 1 && node.values.first.same?(call) && unused?(node.targets.first?)
        else                           false
        end
      end
    end

    private def header_index?(arguments : Array(Crystal::ASTNode)) : Bool
      index = arguments.first?
      arguments.size == 1 && index.is_a?(Crystal::NumberLiteral) && index.value == HEADER_INDEX
    end

    private def unused?(target : Crystal::ASTNode?) : Bool
      target.is_a?(Crystal::Underscore) || (target.is_a?(Crystal::Var) && target.name.starts_with?(UNUSED_PREFIX))
    end

    private def type_verifies?(source : Source, call : Crystal::Call, frame : Flow::Frame) : Bool
      collector = DecodeCollector.new
      source.ast.accept(collector)
      type_calls = collector.calls_by_type.find(&.any?(&.same?(call))) || return false
      type_calls.any? { |other| decode?(other, frame) && surely_verifying?(other, frame) }
    end

    # The token can be another one, so only a call that names its algorithm counts.
    private def surely_verifying?(call : Crystal::Call, frame : Flow::Frame) : Bool
      verifying?(call, frame) && !variable?(call, VERIFY) && algorithm_argument(call).is_a?(Crystal::Path)
    end

    private def sibling_verifies?(source : Source, call : Crystal::Call, frame : Flow::Frame) : Bool
      token = token_argument(call) || return false
      Flow::NodeFinder.found_in?(frame.unit.node) do |node|
        node.is_a?(Crystal::Call) && !node.same?(call) && same_token?(token, token_argument(node), frame) &&
          verifier?(source, node, frame)
      end
    end

    private def verifier?(source : Source, call : Crystal::Call, frame : Flow::Frame) : Bool
      return verifying?(call, frame) if decode?(call, frame)
      return true if call.name == KEY_SET_VALIDATE && !call.obj.nil?

      declarations(source).methods(call, frame).any? { |method| verifies_first_parameter?(method.definition, frame) }
    end

    private def verifies_first_parameter?(definition : Crystal::Def, frame : Flow::Frame) : Bool
      parameter = definition.args.first?.try(&.name) || return false
      Flow::NodeFinder.found_in?(definition.body) do |node|
        node.is_a?(Crystal::Call) && decode?(node, frame) && verifying?(node, frame) &&
          token_argument(node).try(&.to_s) == parameter
      end
    end

    private def token_argument(call : Crystal::Call) : Crystal::ASTNode?
      call.args.first? || named(call, TOKEN).try(&.value)
    end

    private def verifying?(call : Crystal::Call, frame : Flow::Frame) : Bool
      algorithm?(call) && !disabled?(call, VERIFY) && !unsigned?(call, frame)
    end

    private def same_token?(token : Crystal::ASTNode, other : Crystal::ASTNode?, frame : Flow::Frame) : Bool
      return false unless other

      token_forms(token, frame).intersects?(token_forms(other, frame))
    end

    private def token_forms(node : Crystal::ASTNode, frame : Flow::Frame) : Set(String)
      forms = Set{node.to_s}
      return forms unless node.is_a?(Crystal::Var)

      frame.lookup(node.name).try(&.assignments.each { |assignment| forms << assignment.value.to_s })
      forms
    end

    private class DecodeCollector < Crystal::Visitor
      getter calls_by_type = Array(Array(Crystal::Call)).new

      @enclosing = Array(Array(Crystal::Call)).new

      def visit(node : Crystal::ClassDef | Crystal::ModuleDef)
        type_calls = Array(Crystal::Call).new
        @calls_by_type << type_calls
        @enclosing << type_calls
        true
      end

      def end_visit(node : Crystal::ClassDef | Crystal::ModuleDef)
        @enclosing.pop
      end

      def visit(node : Crystal::Call)
        return true unless node.name == DECODE

        @enclosing.last?.try(&.<<(node))
        true
      end

      def visit(node : Crystal::ASTNode)
        true
      end
    end
  end
end
