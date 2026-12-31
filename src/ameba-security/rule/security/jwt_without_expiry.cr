module Ameba::Rule::Security
  # A rule that disallows creating tokens without an expiry.
  #
  # A token without an `exp` claim stays valid until the signing key changes,
  # so a leaked token works forever.
  #
  # - High: the payload is a hash or named tuple literal without an `exp` key,
  #   written in the call or held by a variable of the method.
  # - Medium: part of such a payload is not a literal, such as a merged value,
  #   or nothing in the project decodes a token.
  #
  # A payload that is a parameter is followed to the calls of its method in the
  # same file, and a payload that a method of the project returns is read there.
  # A payload of another kind is not reported, and neither is a `JWT.encode`
  # that gets no key or that the project declares itself.
  #
  # For example, this is considered invalid:
  #
  # ```
  # JWT.encode({"user_id" => user.id}, key, JWT::Algorithm::HS256)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # JWT.encode({"user_id" => user.id, "exp" => 1.hour.from_now.to_unix}, key, JWT::Algorithm::HS256)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/JwtWithoutExpiry:
  #   Enabled: true
  #   MinConfidence: High
  #   Receivers: [JWT]
  #   ExpiryClaims: [exp]
  # ```
  #
  # Reference: [CWE-613](https://cwe.mitre.org/data/definitions/613.html)
  class JwtWithoutExpiry < Base
    properties do
      since_version "0.1.0"
      description "Disallows creating tokens without an expiry"
      min_confidence :high, as: Confidence
      enabled false
      receivers ["JWT"] of String, as: Array(String)
      expiry_claims ["exp"] of String, as: Array(String)
    end

    MSG     = "Token is created without an `exp` claim, so it never expires; add an expiry"
    MSG_MAY = "Token may be created without an `exp` claim; part of its payload comes from elsewhere"

    ENCODE        = "encode"
    DECODE        = "decode"
    PAYLOAD       = "payload"
    SELF_NAME     = "self"
    INDEX_ASSIGN  = "[]="
    MERGE_METHODS = %w[merge merge!]
    COPY_METHODS  = %w[to_h dup clone]
    MAX_DEPTH     = 8

    # The keys that a payload has on every path. `open` when part of it is not a literal.
    private record Claims, keys : Set(String), open : Bool = false do
      def merge(other : Claims) : Claims
        Claims.new(keys + other.keys, open || other.open)
      end

      def common(other : Claims) : Claims
        Claims.new(keys & other.keys, open || other.open)
      end
    end

    # A token whose payload is a parameter of `definition`, at `position`.
    private record Passed, payload : Crystal::Var, definition : Crystal::Def, position : Int32

    protected def examine(source : Source) : Nil
      return unless source.code.includes?(ENCODE)

      creations = Creations.new(self, source)
      Flow::Visitor.walk(source.ast, creations)
      return if creations.passed.empty?

      callers = Callers.new(self, source, creations.passed)
      Flow::Visitor.walk(source.ast, callers)
      creations.passed.each { |passed| report_passed(source, passed, callers.claims_of(passed)) }
    end

    protected def encode?(call : Crystal::Call, frame : Flow::Frame) : Bool
      call.name == ENCODE && receivers.any? { |receiver| Flow.constant_named?(call.obj, receiver, frame) }
    end

    protected def own_encode?(source : Source, call : Crystal::Call, frame : Flow::Frame) : Bool
      declarations(source).methods(call, frame).present?
    end

    protected def report_claims(source : Source, payload : Crystal::ASTNode, claims : Claims) : Nil
      report_missing(source, payload, certain: !claims.open) unless expiry?(claims)
    end

    protected def expiry?(claims : Claims) : Bool
      claims.keys.any?(&.in?(expiry_claims))
    end

    protected def claims(source : Source, node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32 = 0) : Claims?
      return if depth > MAX_DEPTH

      case node
      when Crystal::HashLiteral       then literal_claims(node.entries.map(&.key))
      when Crystal::NamedTupleLiteral then Claims.new(node.entries.to_set(&.key))
      when Crystal::Var               then variable_claims(source, node, frame, depth)
      when Crystal::Call              then call_claims(source, node, frame, depth)
      end
    end

    private def report_passed(source : Source, passed : Passed, found : Array(Claims?)) : Nil
      missing = found.compact.reject { |claims| expiry?(claims) }
      return if missing.empty?

      report_missing(source, passed.payload, certain: missing.size == found.size && missing.none?(&.open))
    end

    private def report_missing(source : Source, payload : Crystal::ASTNode, certain : Bool) : Nil
      return report(source, payload, MSG_MAY, Confidence::Medium) unless certain

      report(source, payload, MSG, decoded?(source) ? Confidence::High : Confidence::Medium)
    end

    # A token that nothing in the project decodes is made for another service.
    private def decoded?(source : Source) : Bool
      decodes = receivers.map { |receiver| "#{receiver}.#{DECODE}" }
      return true if decodes.any? { |text| source.code.includes?(text) }

      project = project(source)
      project.paths.any? { |path| project.text(path).try { |code| decodes.any? { |text| code.includes?(text) } } }
    end

    private def literal_claims(keys : Array(Crystal::ASTNode)) : Claims
      names = keys.compact_map { |key| claim_name(key) }
      Claims.new(names.to_set, names.size < keys.size)
    end

    private def claim_name(key : Crystal::ASTNode) : String?
      key.value if key.is_a?(Crystal::StringLiteral) || key.is_a?(Crystal::SymbolLiteral)
    end

    private def variable_claims(source : Source, variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : Claims?
      binding = frame.lookup(variable.name) || return
      return if binding.kind.parameter? && !binding.overwritten_before?(variable)

      assignments = binding.assignments[binding.first_readable(variable)..]
      found = Array(Claims).new
      assignments.each { |assignment| found << (claims(source, assignment.value, assignment.frame, depth + 1) || return) }
      common(found).try(&.merge(assigned_claims(variable.name, frame)))
    end

    private def call_claims(source : Source, call : Crystal::Call, frame : Flow::Frame, depth : Int32) : Claims?
      receiver = call.obj
      return returned_claims(source, call, frame, depth) unless receiver && call.name.in?(COPY_METHODS + MERGE_METHODS)
      return claims(source, receiver, frame, depth + 1) if call.name.in?(COPY_METHODS) && call.args.empty?
      return unless call.name.in?(MERGE_METHODS) && call.args.size == 1

      base = claims(source, receiver, frame, depth + 1) || return
      base.merge(claims(source, call.args.first, frame, depth + 1) || Claims.new(Set(String).new, open: true))
    end

    # The claims that the methods of the project that the call reaches return, when they agree about the expiry.
    private def returned_claims(source : Source, call : Crystal::Call, frame : Flow::Frame, depth : Int32) : Claims?
      methods = declarations(source).methods(call, frame).select(&.accepts?(call))
      found = Array(Claims).new
      methods.each { |method| found << (result_claims(source, method.definition, depth) || return) }
      common(found) if found.all? { |claims| expiry?(claims) } || found.none? { |claims| expiry?(claims) }
    end

    private def common(found : Array(Claims)) : Claims?
      found.reduce { |all, other| all.common(other) } unless found.empty?
    end

    # The claims of the last expression of a method that has no `return`.
    private def result_claims(source : Source, definition : Crystal::Def, depth : Int32) : Claims?
      return if Flow::NodeFinder.found_in?(definition.body, &.is_a?(Crystal::Return))

      scopes = Array(Flow::Frame).new
      Flow::Visitor.new(definition) { |_, frame| scopes << frame.root if frame.root.node.same?(definition) }
      result = definition.body
      result = result.expressions.last? if result.is_a?(Crystal::Expressions)
      scope = scopes.last?
      claims(source, result, scope, depth + 1) if result && scope
    end

    # The keys set with `name["key"] = value` anywhere in the method.
    protected def assigned_claims(name : String, frame : Flow::Frame) : Claims
      keys = Array(Crystal::ASTNode).new
      Flow::NodeFinder.found_in?(frame.unit.node) do |node|
        receiver = node.obj if node.is_a?(Crystal::Call) && node.name == INDEX_ASSIGN && node.args.size == 2
        keys << node.as(Crystal::Call).args.first if receiver.is_a?(Crystal::Var) && receiver.name == name
        false
      end
      literal_claims(keys)
    end

    private class Creations
      include Flow::Listener

      getter passed = Array(Passed).new

      def initialize(@rule : JwtWithoutExpiry, @source : Source)
      end

      def on_node(node : Crystal::ASTNode, frame : Flow::Frame) : Nil
        return unless node.is_a?(Crystal::Call) && @rule.encode?(node, frame)
        return unless payload = payload_argument(node)
        return unless keyed?(node)
        return if @rule.own_encode?(@source, node, frame)

        if claims = @rule.claims(@source, payload, frame)
          @rule.report_claims(@source, payload, claims)
        elsif payload.is_a?(Crystal::Var)
          parameter_payload(payload, frame).try { |found| @passed << found }
        end
      end

      private def keyed?(call : Crystal::Call) : Bool
        call.args.size + (call.named_args.try(&.size) || 0) > 1
      end

      private def payload_argument(call : Crystal::Call) : Crystal::ASTNode?
        call.args.first? || call.named_args.try(&.find(&.name.== PAYLOAD)).try(&.value)
      end

      private def parameter_payload(payload : Crystal::Var, frame : Flow::Frame) : Passed?
        binding = frame.lookup(payload.name)
        definition = frame.unit.node
        return unless binding && binding.kind.parameter? && definition.is_a?(Crystal::Def)
        return if @rule.expiry?(@rule.assigned_claims(payload.name, frame))

        position = definition.args.index { |arg| arg.name == payload.name }
        Passed.new(payload, definition, position) if position
      end
    end

    private class Callers
      include Flow::Listener

      @claims = Hash(Passed, Array(Claims?)).new

      def initialize(@rule : JwtWithoutExpiry, @source : Source, @passed : Array(Passed))
      end

      def claims_of(passed : Passed) : Array(Claims?)
        @claims[passed]? || Array(Claims?).new
      end

      def on_node(node : Crystal::ASTNode, frame : Flow::Frame) : Nil
        return unless node.is_a?(Crystal::Call) && own_receiver?(node.obj)

        @passed.each do |passed|
          next unless node.name == passed.definition.name
          next unless argument = argument(node, passed)

          (@claims[passed] ||= Array(Claims?).new) << @rule.claims(@source, argument, frame)
        end
      end

      private def own_receiver?(receiver : Crystal::ASTNode?) : Bool
        receiver.nil? || receiver.is_a?(Crystal::Path) || (receiver.is_a?(Crystal::Var) && receiver.name == SELF_NAME)
      end

      private def argument(call : Crystal::Call, passed : Passed) : Crystal::ASTNode?
        name = passed.definition.args[passed.position].name
        named = call.named_args.try(&.find(&.name.== name)).try(&.value)
        return named if named
        return if call.args.any? { |arg| arg.is_a?(Crystal::Splat | Crystal::DoubleSplat) }

        call.args[passed.position]?
      end
    end
  end
end
