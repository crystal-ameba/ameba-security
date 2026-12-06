module Ameba::Rule::Security
  # A rule that disallows turning off TLS certificate verification.
  #
  # A client that does not verify the certificate of the server it talks to
  # can be redirected to a different host without noticing. `HTTP::Client`
  # verifies certificates by default, so this only happens when the code asks
  # for it. Server contexts are not reported, because `NONE` is their normal
  # default.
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
  # ```
  #
  # Reference: [CWE-295](https://cwe.mitre.org/data/definitions/295.html)
  class TlsVerificationDisabled < Base
    properties do
      since_version "0.1.0"
      description "Disallows turning off TLS certificate verification"
    end

    MSG_UNCONDITIONAL = "TLS certificate verification is turned off; remove this or pin the expected certificate"
    MSG_CONDITIONAL   = "TLS certificate verification can be turned off here; make sure this cannot happen in production"

    VERIFY_MODE_SETTER = "verify_mode="
    VERIFY_MODE_ARG    = "verify_mode"
    VERIFY_NONE        = %w[VerifyMode NONE]
    VERIFYING_MODES    = %w[VerifyMode::PEER VerifyMode::FAIL_IF_NO_PEER_CERT]
    INSECURE_CALL      = "insecure"
    CLIENT_CONTEXT     = %w[Context Client]
    SERVER_CONTEXT     = %w[Context Server]
    OPT_IN_NAME        = /insecure|unsafe|unverified|(no|skip)_?verif/i
    TEST_ENVIRONMENT   = /\b(test|testing|spec|dev|development)\b/i

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless disabling?(node)
      return if server_context?(node, frame)

      confidence = confidence_for(frame)
      report(source, node, message_for(confidence), confidence)
    end

    private def disabling?(call : Crystal::Call) : Bool
      setter?(call) || named_argument?(call) || insecure_client?(call)
    end

    private def setter?(call : Crystal::Call) : Bool
      call.name == VERIFY_MODE_SETTER && !call.obj.nil? && call.args.size == 1 && verify_none?(call.args.first)
    end

    private def named_argument?(call : Crystal::Call) : Bool
      call.named_args.try(&.any? { |arg| arg.name == VERIFY_MODE_ARG && verify_none?(arg.value) }) || false
    end

    private def insecure_client?(call : Crystal::Call) : Bool
      call.name == INSECURE_CALL && path_ends_with?(call.obj, CLIENT_CONTEXT)
    end

    private def verify_none?(node : Crystal::ASTNode) : Bool
      path_ends_with?(node, VERIFY_NONE)
    end

    private def path_ends_with?(node : Crystal::ASTNode?, names : Array(String)) : Bool
      node.is_a?(Crystal::Path) && node.names.last(names.size) == names
    end

    private def server_context?(call : Crystal::Call, frame : Flow::Frame) : Bool
      server_return_type?(frame) || server_receiver?(call.obj, frame)
    end

    private def server_return_type?(frame : Flow::Frame) : Bool
      root = frame.root.node
      root.is_a?(Crystal::Def) && path_ends_with?(root.return_type, SERVER_CONTEXT)
    end

    private def server_receiver?(receiver : Crystal::ASTNode?, frame : Flow::Frame) : Bool
      case receiver
      when Crystal::Call
        receiver.name == "new" && path_ends_with?(receiver.obj, SERVER_CONTEXT)
      when Crystal::Var
        assignments = frame.lookup(receiver.name).try(&.assignments) || Array(Flow::Assignment).new
        assignments.any? { |assignment| server_receiver?(assignment.value, assignment.frame) }
      else
        false
      end
    end

    private def confidence_for(frame : Flow::Frame) : Confidence
      conditionals = frame.ancestors.select { |node| conditional?(node) }
      return opt_in_helper?(frame) ? Confidence::Medium : Confidence::High if conditionals.empty?
      return Confidence::Low if conditionals.any? { |node| test_environment?(node) || verifying_branch?(node) }

      Confidence::Medium
    end

    private def opt_in_helper?(frame : Flow::Frame) : Bool
      root = frame.root.node
      root.is_a?(Crystal::Def) && OPT_IN_NAME.matches?(root.name)
    end

    private def message_for(confidence : Confidence) : String
      confidence.high? ? MSG_UNCONDITIONAL : MSG_CONDITIONAL
    end

    private def conditional?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::If | Crystal::Unless | Crystal::Case | Crystal::And | Crystal::Or)
    end

    private def test_environment?(node : Crystal::ASTNode) : Bool
      condition = case node
                  when Crystal::If, Crystal::Unless, Crystal::Case then node.cond
                  when Crystal::And, Crystal::Or                   then node.left
                  end
      !condition.nil? && TEST_ENVIRONMENT.matches?(condition.to_s)
    end

    private def verifying_branch?(node : Crystal::ASTNode) : Bool
      text = node.to_s
      VERIFYING_MODES.any? { |mode| text.includes?(mode) }
    end
  end
end
