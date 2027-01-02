module Ameba::Rule::Security
  # A rule that disallows turning off TLS certificate verification.
  #
  # A client that does not verify the certificate of the server it talks to can
  # be redirected to a different host without noticing.
  #
  # - High: `verify_mode = OpenSSL::SSL::VerifyMode::NONE`,
  #   `OpenSSL::SSL::Context::Client.insecure` or `Context::Client.from_hash`
  #   with `"verify_mode" => "none"`.
  # - Medium: the same under a condition, after a guard clause or in a method
  #   whose name matches `OptInNamePattern`, and `NONE` passed to another
  #   method.
  #
  # `insecure` is not reported when the same context gets another `verify_mode`
  # in the same method. Server contexts are not reported, because `NONE` is
  # their default.
  #
  # For example, this is considered invalid:
  #
  # ```
  # context = OpenSSL::SSL::Context::Client.new
  # context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
  # client = HTTP::Client.new(host, tls: OpenSSL::SSL::Context::Client.insecure)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # context = OpenSSL::SSL::Context::Client.new
  # context.ca_certificates = "/path/to/ca.pem"
  # client = HTTP::Client.new(host, tls: context)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/TlsVerificationDisabled:
  #   Enabled: true
  #   MinConfidence: High
  #   OptInNamePattern: insecure|unsafe|unverified|(no|skip)_?verif
  # ```
  #
  # Reference: [CWE-295](https://cwe.mitre.org/data/definitions/295.html)
  class TlsVerificationDisabled < Base
    properties do
      since_version "0.1.0"
      description "Disallows turning off TLS certificate verification"
      min_confidence :high, as: Confidence
      opt_in_name_pattern "insecure|unsafe|unverified|(no|skip)_?verif"
    end

    MSG_UNCONDITIONAL = "TLS certificate verification is turned off; remove this or pin the expected certificate"
    MSG_CONDITIONAL   = "TLS certificate verification can be turned off here; make sure this cannot happen in production"
    MSG_PASSED_ON     = "`VerifyMode::NONE` is passed on here, so TLS certificate verification may be turned off"

    VERIFY_MODE_SETTER = "verify_mode="
    VERIFY_NONE        = "OpenSSL::SSL::VerifyMode::NONE"
    CLIENT_CONTEXT     = "OpenSSL::SSL::Context::Client"
    SERVER_CONTEXT     = "OpenSSL::SSL::Context::Server"
    INSECURE_CALL      = "insecure"
    FROM_HASH          = "from_hash"
    VERIFY_MODE_KEY    = "verify_mode"
    NONE_VALUE         = "none"
    NEW                = "new"
    COMPARISONS        = %w[== != === in? includes?]
    MAX_DEPTH          = 4

    private enum Resolution
      Branch
      Direct
    end

    @[YAML::Field(ignore: true)]
    private getter opt_in_name_regex : Regex { Regex.new(opt_in_name_pattern, Regex::Options::IGNORE_CASE) }

    def test(source, node : Crystal::Call, scope : AST::Scope)
      return if server_context?(node, scope)
      return unless confidence = confidence_for(node, scope)

      report(source, node, message_for(confidence, node), confidence)
    end

    private def confidence_for(call : Crystal::Call, scope : AST::Scope) : Confidence?
      confidence = shape_confidence(call, scope) || return
      return if verified_later?(call, scope)

      conditional?(call, scope) || opt_in_method?(scope) ? confidence.lower : confidence
    end

    # `insecure` only leaves the mode unset, so a later `verify_mode =` with another mode on the same context turns the check on.
    private def verified_later?(call : Crystal::Call, scope : AST::Scope) : Bool
      return false unless call.name == INSECURE_CALL

      unit = scope.unit.node
      name = nil
      Flow::NodeFinder.found_in?(unit) do |node|
        target = node.target if node.is_a?(Crystal::Assign) && node.value.same?(call)
        name = target.name if target.is_a?(Crystal::Var)
        !name.nil?
      end
      return false unless context = name

      Flow::NodeFinder.found_in?(unit) { |node| node.is_a?(Crystal::Call) && verifying_setter?(node, context, scope) }
    end

    private def verifying_setter?(call : Crystal::Call, context : String, scope : AST::Scope) : Bool
      receiver = call.obj
      return false unless call.name == VERIFY_MODE_SETTER && receiver.is_a?(Crystal::Var) && receiver.name == context

      call.args.size == 1 && none_resolution(call.args.first, scope).nil?
    end

    private def shape_confidence(call : Crystal::Call, scope : AST::Scope) : Confidence?
      if resolution = disabling(call, scope)
        return resolution.direct? ? Confidence::High : Confidence::Medium
      end

      Confidence::Medium if passes_none?(call, scope)
    end

    private def disabling(call : Crystal::Call, scope : AST::Scope) : Resolution?
      return setter_resolution(call, scope) if call.name == VERIFY_MODE_SETTER

      Resolution::Direct if insecure_client?(call, scope) || hash_without_verification?(call, scope)
    end

    private def setter_resolution(call : Crystal::Call, scope : AST::Scope) : Resolution?
      return if call.obj.nil? || call.args.size != 1

      none_resolution(call.args.first, scope)
    end

    private def insecure_client?(call : Crystal::Call, scope : AST::Scope) : Bool
      call.name == INSECURE_CALL && Flow.constant_named?(call.obj, CLIENT_CONTEXT, scope)
    end

    private def hash_without_verification?(call : Crystal::Call, scope : AST::Scope) : Bool
      return false unless call.name == FROM_HASH && Flow.constant_named?(call.obj, CLIENT_CONTEXT, scope)

      params = call.args.first?
      case params
      when Crystal::HashLiteral
        params.entries.any? { |entry| verification_off_entry?(entry.key, entry.value) }
      when Crystal::NamedTupleLiteral
        params.entries.any? { |entry| verification_off_entry?(entry.key, entry.value) }
      else
        false
      end
    end

    private def verification_off_entry?(key : Crystal::ASTNode | String, value : Crystal::ASTNode) : Bool
      name = key.is_a?(String) ? key : key.as?(Crystal::StringLiteral).try(&.value)
      text = value.as?(Crystal::StringLiteral).try(&.value)
      name == VERIFY_MODE_KEY && text == NONE_VALUE
    end

    private def none_resolution(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32 = 0) : Resolution?
      return if depth > MAX_DEPTH
      return Resolution::Direct if Flow.constant_named?(node, VERIFY_NONE, scope)

      case value = scope.constants.resolve(node)
      when Crystal::Var
        variable_resolution(value, scope, depth)
      when Crystal::If
        branch_resolution(value, scope, depth)
      when Crystal::Path
        none_resolution(value, scope, depth + 1) unless value.same?(node)
      end
    end

    private def variable_resolution(variable : Crystal::Var, scope : AST::Scope, depth : Int32) : Resolution?
      results = scope.assignments(variable.name).compact_map { |assignment| none_resolution(assignment.value, assignment.scope, depth + 1) }
      results.includes?(Resolution::Direct) ? Resolution::Direct : results.first?
    end

    private def branch_resolution(node : Crystal::If, scope : AST::Scope, depth : Int32) : Resolution?
      arms = [node.then, node.else].compact_map { |arm| none_resolution(arm, scope, depth + 1) }
      Resolution::Branch unless arms.empty?
    end

    private def passes_none?(call : Crystal::Call, scope : AST::Scope) : Bool
      return false if call.name == VERIFY_MODE_SETTER || call.name.in?(COMPARISONS)

      Flow.argument_values(call).any? { |value| none_value?(value, scope) }
    end

    private def none_value?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      case node
      when Crystal::HashLiteral
        node.entries.any? { |entry| none_value?(entry.value, scope) }
      when Crystal::NamedTupleLiteral
        node.entries.any? { |entry| none_value?(entry.value, scope) }
      else
        Flow.constant_named?(node, VERIFY_NONE, scope)
      end
    end

    private def server_context?(call : Crystal::Call, scope : AST::Scope) : Bool
      server_return_type?(scope) || server_receiver?(call.obj, scope, 0)
    end

    private def server_return_type?(scope : AST::Scope) : Bool
      root = scope.root.node
      root.is_a?(Crystal::Def) && Flow.constant_named?(root.return_type, SERVER_CONTEXT, scope)
    end

    private def server_receiver?(receiver : Crystal::ASTNode?, scope : AST::Scope, depth : Int32) : Bool
      return false if depth > MAX_DEPTH

      case receiver
      when Crystal::Call
        receiver.name == NEW && Flow.constant_named?(receiver.obj, SERVER_CONTEXT, scope)
      when Crystal::Var
        assignments = scope.assignments(receiver.name)
        assignments.any? { |assignment| server_receiver?(assignment.value, assignment.scope, depth + 1) }
      else
        false
      end
    end

    private def conditional?(call : Crystal::Call, scope : AST::Scope) : Bool
      scope.ancestors.any? { |node| node.is_a?(Crystal::If | Crystal::Unless | Crystal::Case | Crystal::And | Crystal::Or) } ||
        after_guard_clause?(call, scope)
    end

    # `return context if verify` before the call leaves the rest of the method under a condition.
    private def after_guard_clause?(call : Crystal::Call, scope : AST::Scope) : Bool
      definition = scope.root.node
      limit = call.location
      return false unless definition.is_a?(Crystal::Def) && limit

      body = definition.body
      statements = body.is_a?(Crystal::Expressions) ? body.expressions : [body]
      statements.any? do |statement|
        location = statement.location
        guard_clause?(statement) && !location.nil? && Flow.position(location) < Flow.position(limit)
      end
    end

    private def guard_clause?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::If | Crystal::Unless) && (returns?(node.then) || returns?(node.else))
    end

    private def returns?(node : Crystal::ASTNode) : Bool
      node = node.expressions.last? if node.is_a?(Crystal::Expressions)
      node.is_a?(Crystal::Return)
    end

    private def opt_in_method?(scope : AST::Scope) : Bool
      definition = scope.root.node
      definition.is_a?(Crystal::Def) && opt_in_name_regex.matches?(definition.name)
    end

    private def message_for(confidence : Confidence, call : Crystal::Call) : String
      return MSG_UNCONDITIONAL if confidence.high?

      call.name == VERIFY_MODE_SETTER || call.name == INSECURE_CALL || call.name == FROM_HASH ? MSG_CONDITIONAL : MSG_PASSED_ON
    end
  end
end
