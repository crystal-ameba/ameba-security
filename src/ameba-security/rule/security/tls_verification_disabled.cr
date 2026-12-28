module Ameba::Rule::Security
  # A rule that disallows turning off TLS certificate verification.
  #
  # A client that does not verify the certificate of the server it talks to
  # can be redirected to a different host without noticing. The rule reports
  # `verify_mode =` with `OpenSSL::SSL::VerifyMode::NONE` (given directly, or
  # through a constant, a local variable or a branch of a ternary of the same
  # file), `OpenSSL::SSL::Context::Client.insecure` and
  # `OpenSSL::SSL::Context::Client.from_hash` with `"verify_mode" => "none"`.
  # With `NONE`, a client handshake continues whatever the result of checking
  # the certificate of the server (`SSL_CTX_set_verify(3)` of OpenSSL), and
  # `insecure` leaves out the `PEER` mode that `Context::Client.new` sets, so
  # OpenSSL uses its default `NONE`. Code under a condition is reported at
  # medium confidence, other code at high confidence. Code after a guard
  # clause such as `return context if verify` is under a condition too.
  # `insecure` is not reported when the same context gets another
  # `verify_mode` in the same method. Code in a method whose
  # name says that it is insecure on purpose is reported at medium confidence
  # too: `OptInNamePattern` holds this naming convention, and a project can
  # change it. Any other use of the `NONE` constant as a value, such as an
  # argument to another method, is reported at medium confidence. A mode
  # built with `VerifyMode.new` is not followed. Server contexts are not
  # reported, because `NONE` is their normal default. With default settings
  # the rule reports unconditional code outside such methods.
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

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return if server_context?(node, frame)
      return unless confidence = confidence_for(node, frame)

      report(source, node, message_for(confidence, node), confidence)
    end

    private def confidence_for(call : Crystal::Call, frame : Flow::Frame) : Confidence?
      confidence = shape_confidence(call, frame) || return
      return if verified_later?(call, frame)

      conditional?(call, frame) || opt_in_method?(frame) ? confidence.lower : confidence
    end

    # `insecure` only leaves the mode unset, so a later `verify_mode =` with another mode on the same context turns the check on.
    private def verified_later?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return false unless call.name == INSECURE_CALL

      unit = frame.unit.node
      name = nil
      Flow::NodeFinder.found_in?(unit) do |node|
        target = node.target if node.is_a?(Crystal::Assign) && node.value.same?(call)
        name = target.name if target.is_a?(Crystal::Var)
        !name.nil?
      end
      return false unless context = name

      Flow::NodeFinder.found_in?(unit) { |node| node.is_a?(Crystal::Call) && verifying_setter?(node, context, frame) }
    end

    private def verifying_setter?(call : Crystal::Call, context : String, frame : Flow::Frame) : Bool
      receiver = call.obj
      return false unless call.name == VERIFY_MODE_SETTER && receiver.is_a?(Crystal::Var) && receiver.name == context

      call.args.size == 1 && none_resolution(call.args.first, frame).nil?
    end

    private def shape_confidence(call : Crystal::Call, frame : Flow::Frame) : Confidence?
      if resolution = disabling(call, frame)
        return resolution.direct? ? Confidence::High : Confidence::Medium
      end

      Confidence::Medium if passes_none?(call, frame)
    end

    private def disabling(call : Crystal::Call, frame : Flow::Frame) : Resolution?
      return setter_resolution(call, frame) if call.name == VERIFY_MODE_SETTER

      Resolution::Direct if insecure_client?(call, frame) || hash_without_verification?(call, frame)
    end

    private def setter_resolution(call : Crystal::Call, frame : Flow::Frame) : Resolution?
      return if call.obj.nil? || call.args.size != 1

      none_resolution(call.args.first, frame)
    end

    private def insecure_client?(call : Crystal::Call, frame : Flow::Frame) : Bool
      call.name == INSECURE_CALL && Flow.constant_named?(call.obj, CLIENT_CONTEXT, frame)
    end

    private def hash_without_verification?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return false unless call.name == FROM_HASH && Flow.constant_named?(call.obj, CLIENT_CONTEXT, frame)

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

    private def none_resolution(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32 = 0) : Resolution?
      return if depth > MAX_DEPTH
      return Resolution::Direct if Flow.constant_named?(node, VERIFY_NONE, frame)

      case value = frame.constants.resolve(node)
      when Crystal::Var
        variable_resolution(value, frame, depth)
      when Crystal::If
        branch_resolution(value, frame, depth)
      when Crystal::Path
        none_resolution(value, frame, depth + 1) unless value.same?(node)
      end
    end

    private def variable_resolution(variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : Resolution?
      results = frame.assignments(variable.name).compact_map { |assignment| none_resolution(assignment.value, assignment.frame, depth + 1) }
      results.includes?(Resolution::Direct) ? Resolution::Direct : results.first?
    end

    private def branch_resolution(node : Crystal::If, frame : Flow::Frame, depth : Int32) : Resolution?
      arms = [node.then, node.else].compact_map { |arm| none_resolution(arm, frame, depth + 1) }
      Resolution::Branch unless arms.empty?
    end

    private def passes_none?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return false if call.name == VERIFY_MODE_SETTER || call.name.in?(COMPARISONS)

      Flow.argument_values(call).any? { |value| none_value?(value, frame) }
    end

    private def none_value?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      case node
      when Crystal::HashLiteral
        node.entries.any? { |entry| none_value?(entry.value, frame) }
      when Crystal::NamedTupleLiteral
        node.entries.any? { |entry| none_value?(entry.value, frame) }
      else
        Flow.constant_named?(node, VERIFY_NONE, frame)
      end
    end

    private def server_context?(call : Crystal::Call, frame : Flow::Frame) : Bool
      server_return_type?(frame) || server_receiver?(call.obj, frame, 0)
    end

    private def server_return_type?(frame : Flow::Frame) : Bool
      root = frame.root.node
      root.is_a?(Crystal::Def) && Flow.constant_named?(root.return_type, SERVER_CONTEXT, frame)
    end

    private def server_receiver?(receiver : Crystal::ASTNode?, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH

      case receiver
      when Crystal::Call
        receiver.name == NEW && Flow.constant_named?(receiver.obj, SERVER_CONTEXT, frame)
      when Crystal::Var
        assignments = frame.assignments(receiver.name)
        assignments.any? { |assignment| server_receiver?(assignment.value, assignment.frame, depth + 1) }
      else
        false
      end
    end

    private def conditional?(call : Crystal::Call, frame : Flow::Frame) : Bool
      frame.ancestors.any? { |node| node.is_a?(Crystal::If | Crystal::Unless | Crystal::Case | Crystal::And | Crystal::Or) } ||
        after_guard_clause?(call, frame)
    end

    # `return context if verify` before the call leaves the rest of the method under a condition.
    private def after_guard_clause?(call : Crystal::Call, frame : Flow::Frame) : Bool
      scope = frame.root.node
      limit = call.location
      return false unless scope.is_a?(Crystal::Def) && limit

      body = scope.body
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

    private def opt_in_method?(frame : Flow::Frame) : Bool
      scope = frame.root.node
      scope.is_a?(Crystal::Def) && opt_in_name_regex.matches?(scope.name)
    end

    private def message_for(confidence : Confidence, call : Crystal::Call) : String
      return MSG_UNCONDITIONAL if confidence.high?

      call.name == VERIFY_MODE_SETTER || call.name == INSECURE_CALL || call.name == FROM_HASH ? MSG_CONDITIONAL : MSG_PASSED_ON
    end
  end
end
