require "../../support/secret_names"

module Ameba::Rule::Security
  # A rule that disallows literal fallbacks for secrets read from the environment.
  #
  # When the variable is missing, the literal becomes the real secret of every
  # deployment that forgot to set it.
  #
  # - High: a literal fallback written directly after the read of a
  #   secret-named variable, such as a session or signing secret.
  #
  # Reported one level lower: a fallback under a condition on the environment
  # (`EnvironmentPredicates`), a name that ends in one of
  # `ServiceCredentialNames` (`DB_PASSWORD`), and a variable that a file of the
  # same folder named after the production environment (`ProductionFileNames`)
  # also reads.
  #
  # Secrets are found by name (`SecretNames`, `NotSecretNames`); `key` alone is
  # not one of the words. Files named after a development or test environment
  # are skipped, and so is a fallback that is a switch (`true`, `off`), a
  # number or an empty text.
  #
  # For example, this is considered invalid:
  #
  # ```
  # SECRET = ENV["SESSION_SECRET"]? || "change-me-please"
  # key = ENV.fetch("API_KEY", "default-key")
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # SECRET = ENV["SESSION_SECRET"]
  # key = ENV.fetch("API_KEY") { raise "API_KEY is not set" }
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/SecretEnvFallback:
  #   Enabled: true
  #   MinConfidence: High
  #   SecretNames: [secret, password, passwd, pwd, pass, token, api_key, apikey, private_key, secret_key, signing_key, encryption_key, access_key, master_key, credential, credentials, salt, key_base]
  #   NotSecretNames: [ttl, max, limit, prefix, format, url, path, file, name, header, type, kind, id, size, length, count, email, issuer, audience, interval, timeout, expiry]
  #   ServiceCredentialNames: [password, passwd, pwd, pass, api_key, apikey, access_key, client_secret]
  #   AllowedLiterals: []
  #   NonProductionFileNames: [development, dev, test, testing]
  #   ProductionFileNames: [production, prod]
  #   EnvironmentPredicates: [development?, test?, production?]
  # ```
  #
  # Reference: [CWE-798](https://cwe.mitre.org/data/definitions/798.html)
  class SecretEnvFallback < Base
    properties do
      since_version "0.1.0"
      description "Disallows literal fallbacks for secrets read from the environment"
      min_confidence :high, as: Confidence
      secret_names Support::SecretNames::DEFAULT_SECRET_WORDS, as: Array(String)
      not_secret_names Support::SecretNames::DEFAULT_QUALIFIER_WORDS + %w[interval timeout expiry], as: Array(String)
      service_credential_names %w[password passwd pwd pass api_key apikey access_key client_secret], as: Array(String)
      allowed_literals [] of String, as: Array(String)
      non_production_file_names %w[development dev test testing], as: Array(String)
      production_file_names %w[production prod], as: Array(String)
      environment_predicates %w[development? test? production?], as: Array(String)
    end

    MSG = "Secret falls back to a literal when the variable is missing; fail at start-up when it is not set"

    ENV_NAME             = "ENV"
    OPTIONAL_READ        = "[]?"
    FETCH                = "fetch"
    OR_ASSIGN            = "||"
    CONCATENATION        = "+"
    COMPARISONS          = %w[== != === =~ !~ in? includes? starts_with? ends_with? matches?]
    SWITCH_VALUES        = %w[true false yes no on off]
    MAX_DEPTH            = 8
    CONSTANT_PLACEHOLDER = "x"

    @[YAML::Field(ignore: true)]
    private getter matcher : Support::SecretNames::Matcher { Support::SecretNames::Matcher.new(secret_names, not_secret_names) }

    @[YAML::Field(ignore: true)]
    private getter service_matcher : Support::SecretNames::Matcher { Support::SecretNames::Matcher.new(service_credential_names, service_credential_names) }

    protected def non_production?(source : Source) : Bool
      super || non_production_file?(source)
    end

    def test(source, node : Crystal::Or, scope : AST::Scope)
      return unless secret_read?(node.left, scope, 0)
      return unless confidence = or_confidence(node, scope)

      report_guarded(source, node, confidence, scope)
    end

    def test(source, node : Crystal::OpAssign, scope : AST::Scope)
      return unless node.op == OR_ASSIGN
      return unless secret_variable?(node.target, scope, 0)
      return unless literal?(node.value, scope)

      report_guarded(source, node, Confidence::High, scope)
    end

    def test(source, node : Crystal::Call, scope : AST::Scope)
      return unless secret_fetch?(node, scope)
      return unless confidence = fetch_confidence(node, scope)

      report_guarded(source, node, confidence, scope)
    end

    private def report_guarded(source : Source, node : Crystal::ASTNode, confidence : Confidence, scope : AST::Scope) : Nil
      names = env_names(node, scope, 0)
      confidence = confidence.lower if environment_guarded?(node, scope)
      confidence = confidence.try(&.lower) if names.any? { |name| service_matcher.qualified?(name) }
      confidence = confidence.try(&.lower) if names.any? { |name| read_in_production_file?(source, name) }
      return unless confidence

      report(source, node, MSG, confidence)
    end

    private def env_names(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32) : Array(String)
      return Array(String).new if depth > MAX_DEPTH

      case node
      when Crystal::Or
        env_names(node.left, scope, depth + 1)
      when Crystal::OpAssign
        env_names(node.target, scope, depth + 1)
      when Crystal::Call
        name = string_value(node.args.first?) if env_read?(node, scope)
        name ? [name] : Array(String).new
      when Crystal::Var, Crystal::InstanceVar
        scope.assignments(node.name).flat_map { |assignment| env_names(assignment.value, assignment.scope, depth + 1) }
      else
        Array(String).new
      end
    end

    # The settings of the production environment replace the ones of a shared file such as `base.cr`.
    private def read_in_production_file?(source : Source, name : String) : Bool
      own = relative_path(source)
      production_file_names.any? do |stem|
        sibling = (own.parent / "#{stem}.cr").to_s
        text = project(source).text(sibling) unless sibling == own.to_s
        !text.nil? && text.includes?(%("#{name}"))
      end
    end

    private def env_read?(call : Crystal::Call, scope : AST::Scope) : Bool
      call.name.in?(OPTIONAL_READ, FETCH) && env?(call.obj, scope)
    end

    private def non_production_file?(source : Source) : Bool
      stem = source.path.basename.partition('.').first.downcase
      non_production_file_names.any? { |name| name.downcase == stem }
    end

    private def or_confidence(node : Crystal::Or, scope : AST::Scope) : Confidence?
      right = node.right
      return Confidence::High if literal?(right, scope) && !node.left.is_a?(Crystal::Or)

      trailing_confidence(right, scope)
    end

    private def fetch_confidence(call : Crystal::Call, scope : AST::Scope) : Confidence?
      fallback = call.args[1]? || call.block.try(&.body)
      return unless fallback
      return Confidence::High if literal?(fallback, scope)

      trailing_confidence(fallback, scope)
    end

    private def secret_read?(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32) : Bool
      return false if depth > MAX_DEPTH

      case node
      when Crystal::Call then secret_optional_read?(node, scope)
      when Crystal::Or   then secret_read?(node.left, scope, depth + 1)
      else                    secret_variable?(node, scope, depth)
      end
    end

    private def secret_optional_read?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      return false unless node.is_a?(Crystal::Call) && node.name == OPTIONAL_READ && env?(node.obj, scope)

      secret_name?(string_value(node.args.first?))
    end

    private def secret_variable?(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32) : Bool
      return false unless node.is_a?(Crystal::Var | Crystal::InstanceVar)

      scope.assignments(node.name).any? { |assignment| secret_read?(assignment.value, assignment.scope, depth + 1) }
    end

    private def secret_fetch?(call : Crystal::Call, scope : AST::Scope) : Bool
      return false unless call.name == FETCH && env?(call.obj, scope)

      secret_name?(string_value(call.args.first?))
    end

    private def env?(node : Crystal::ASTNode?, scope : AST::Scope) : Bool
      Flow.constant_named?(node, ENV_NAME, scope)
    end

    private def string_value(node : Crystal::ASTNode?) : String?
      node.as?(Crystal::StringLiteral).try(&.value)
    end

    private def secret_name?(name : String?) : Bool
      !name.nil? && matcher.secret?(name)
    end

    private def literal?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      return false unless value = literal_text(node, scope)

      !value.empty? && value.to_f64?.nil? && !value.in?(SWITCH_VALUES) && !allowed_literals.includes?(value)
    end

    private def literal_text(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32 = 0) : String?
      return if depth > MAX_DEPTH

      case value = scope.constants.resolve(node)
      when Crystal::StringLiteral
        value.value
      when Crystal::StringInterpolation
        interpolated_text(value, scope, depth)
      when Crystal::Call
        concatenated_text(value, scope, depth)
      end
    end

    private def interpolated_text(node : Crystal::StringInterpolation, scope : AST::Scope, depth : Int32) : String?
      parts = node.expressions.map { |part| literal_text(part, scope, depth + 1) || constant_placeholder(part, scope) }
      parts.all? ? parts.join : nil
    end

    private def constant_placeholder(node : Crystal::ASTNode, scope : AST::Scope) : String?
      CONSTANT_PLACEHOLDER if Flow.constant?(node, scope)
    end

    private def concatenated_text(call : Crystal::Call, scope : AST::Scope, depth : Int32) : String?
      return unless Flow.concatenation?(call) && call.name == CONCATENATION

      left = literal_text(call.obj.as(Crystal::ASTNode), scope, depth + 1) || return
      right = literal_text(call.args.first, scope, depth + 1) || return
      left + right
    end

    private def trailing_confidence(node : Crystal::ASTNode, scope : AST::Scope) : Confidence?
      case node
      when Crystal::Or
        trailing_confidence(node.right, scope)
      when Crystal::Expressions
        node.expressions.last?.try { |last| trailing_confidence(last, scope) }
      when Crystal::If, Crystal::Unless
        branch_confidence(node, scope)
      else
        Confidence::Medium if literal?(node, scope)
      end
    end

    private def branch_confidence(node : Crystal::If | Crystal::Unless, scope : AST::Scope) : Confidence?
      confidence = [node.then, node.else].compact_map { |arm| trailing_confidence(arm, scope) }.max?
      return confidence unless environment_condition?(node.cond, scope)

      confidence.try(&.lower)
    end

    private def environment_guarded?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      chain = scope.ancestors + [node]
      chain.each_with_index.any? do |ancestor, index|
        branch = chain[index + 1]?
        !branch.nil? && guarded_branch?(ancestor, branch, scope)
      end
    end

    private def guarded_branch?(ancestor : Crystal::ASTNode, branch : Crystal::ASTNode, scope : AST::Scope) : Bool
      case ancestor
      when Crystal::If, Crystal::Unless
        !ancestor.cond.same?(branch) && environment_condition?(ancestor.cond, scope)
      when Crystal::Case
        condition = ancestor.cond
        !condition.nil? && !condition.same?(branch) && environment_condition?(condition, scope)
      else
        false
      end
    end

    private def environment_condition?(condition : Crystal::ASTNode, scope : AST::Scope) : Bool
      scan = EnvironmentScan.new(environment_predicates, scope)
      condition.accept(scan)
      scan.found?
    end

    private class EnvironmentScan < Crystal::Visitor
      getter? found = false

      def initialize(@predicates : Array(String), @scope : AST::Scope)
      end

      def visit(node : Crystal::Call)
        @found = true if node.name.in?(@predicates) || comparison_of_environment?(node)
        !@found
      end

      def visit(node : Crystal::ASTNode)
        !@found
      end

      private def comparison_of_environment?(call : Crystal::Call) : Bool
        return false unless call.name.in?(COMPARISONS)

        operands = [call.obj].compact + call.args
        operands.any? { |operand| reads_environment?(operand) }
      end

      private def reads_environment?(node : Crystal::ASTNode) : Bool
        Flow::NodeFinder.found_in?(node) do |inner|
          inner.is_a?(Crystal::Call) && Flow.constant_named?(inner.obj, ENV_NAME, @scope)
        end
      end
    end
  end
end
