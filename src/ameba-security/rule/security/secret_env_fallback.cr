module Ameba::Rule::Security
  # A rule that disallows literal fallbacks for secrets read from the environment.
  #
  # When the variable is missing, the literal becomes the real secret of
  # every deployment that forgot to set it. A fallback inside a branch for
  # a non-production environment is allowed, and so is a fallback in a file
  # named after a development or test environment.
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
  #   SecretNames: SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|SALT|KEY_BASE|_TOKEN$|_KEY$
  #   AllowedLiterals: []
  # ```
  #
  # Reference: [CWE-798](https://cwe.mitre.org/data/definitions/798.html)
  class SecretEnvFallback < Base
    properties do
      since_version "0.1.0"
      description "Disallows literal fallbacks for secrets read from the environment"
      secret_names "SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|SALT|KEY_BASE|_TOKEN$|_KEY$"
      allowed_literals [] of String, as: Array(String)
    end

    MSG = "Secret falls back to a literal when the variable is missing; fail at start-up when it is not set"

    ENV_NAME                  = "ENV"
    OPTIONAL_READ             = "[]?"
    FETCH                     = "fetch"
    MIN_LITERAL_SIZE          = 4
    NOT_SECRETS               = /(_TTL|_MAX|_LIMIT|_PREFIX|_FORMAT|_URL|_PATH|_FILE|_NAME|_HEADER|TOKENS)$/
    NON_PRODUCTION            = /\b(development|test)\?/
    PRODUCTION                = /\bproduction\?/
    ENV_VARIABLE              = /_ENV"\]\??/
    ENV_COMPARISON            = /_ENV"\]\??\s*[!=]=/
    NON_PRODUCTION_FILE_STEMS = %w[development dev test testing]

    private enum Guard
      NonProduction
      Production
      Comparison
    end

    @[YAML::Field(ignore: true)]
    @name_pattern : Regex?

    protected def non_production?(source : Source) : Bool
      super || non_production_file?(source)
    end

    def test(source, node : Crystal::Or, frame : Flow::Frame)
      name = optional_read_name(node.left) || chained_read_name(node.left)
      return unless secret_name?(name)
      return unless confidence = or_confidence(node)
      return if guarded?(node, frame)

      report(source, node, MSG, confidence)
    end

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless secret_name?(fetch_name(node))
      return unless confidence = fetch_confidence(node)
      return if guarded?(node, frame)

      report(source, node, MSG, confidence)
    end

    private def non_production_file?(source : Source) : Bool
      stem = File.basename(source.path).partition('.').first
      NON_PRODUCTION_FILE_STEMS.includes?(stem.downcase)
    end

    private def or_confidence(node : Crystal::Or) : Confidence?
      right = node.right
      return Confidence::High if literal?(right) && !node.left.is_a?(Crystal::Or)

      Confidence::Medium if trailing_literal?(right)
    end

    private def fetch_confidence(call : Crystal::Call) : Confidence?
      fallback = call.args[1]? || call.block.try(&.body)
      return unless fallback
      return Confidence::High if literal?(fallback)

      Confidence::Medium if trailing_literal?(fallback)
    end

    private def optional_read_name(node : Crystal::ASTNode) : String?
      return unless node.is_a?(Crystal::Call) && node.name == OPTIONAL_READ && env?(node.obj)

      string_value(node.args.first?)
    end

    private def chained_read_name(node : Crystal::ASTNode) : String?
      return unless node.is_a?(Crystal::Or)

      optional_read_name(node.left) || chained_read_name(node.left)
    end

    private def fetch_name(call : Crystal::Call) : String?
      return unless call.name == FETCH && env?(call.obj)

      string_value(call.args.first?)
    end

    private def env?(node : Crystal::ASTNode?) : Bool
      node.is_a?(Crystal::Path) && node.names == [ENV_NAME]
    end

    private def string_value(node : Crystal::ASTNode?) : String?
      node.as?(Crystal::StringLiteral).try(&.value)
    end

    private def secret_name?(name : String?) : Bool
      return false unless name

      name_pattern.matches?(name) && !NOT_SECRETS.matches?(name)
    end

    private def literal?(node : Crystal::ASTNode) : Bool
      return false unless value = string_value(node)

      value.size >= MIN_LITERAL_SIZE && value.to_f64?.nil? && !allowed_literals.includes?(value)
    end

    private def trailing_literal?(node : Crystal::ASTNode) : Bool
      case node
      when Crystal::StringLiteral then literal?(node)
      when Crystal::Or            then trailing_literal?(node.right)
      when Crystal::Expressions   then node.expressions.last?.try { |last| trailing_literal?(last) } || false
      when Crystal::If, Crystal::Unless
        open_arms(node).any? { |arm| trailing_literal?(arm) }
      else
        false
      end
    end

    private def open_arms(node : Crystal::If | Crystal::Unless) : Array(Crystal::ASTNode)
      arms = [node.then, node.else]
      guarded = non_production_arms(node)
      arms.reject { |arm| guarded.any?(&.same?(arm)) }
    end

    private def guarded?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      chain = frame.ancestors + [node]
      chain.each_with_index.any? do |ancestor, index|
        branch = chain[index + 1]?
        !branch.nil? && guarded_branch?(ancestor, branch)
      end
    end

    private def guarded_branch?(ancestor : Crystal::ASTNode, branch : Crystal::ASTNode) : Bool
      case ancestor
      when Crystal::If, Crystal::Unless
        non_production_arms(ancestor).any?(&.same?(branch))
      when Crystal::Case
        condition = ancestor.cond
        !condition.nil? && ENV_VARIABLE.matches?(condition.to_s) && !condition.same?(branch)
      else
        false
      end
    end

    private def non_production_arms(node : Crystal::If | Crystal::Unless) : Array(Crystal::ASTNode)
      then_arm, else_arm = node.is_a?(Crystal::If) ? {node.then, node.else} : {node.else, node.then}

      case guard(node.cond)
      in Guard::NonProduction then [then_arm]
      in Guard::Production    then [else_arm]
      in Guard::Comparison    then [then_arm, else_arm]
      in Nil                  then Array(Crystal::ASTNode).new
      end
    end

    private def guard(condition : Crystal::ASTNode) : Guard?
      return negate(guard(condition.exp)) if condition.is_a?(Crystal::Not)

      text = condition.to_s
      case
      when ENV_COMPARISON.matches?(text) then Guard::Comparison
      when NON_PRODUCTION.matches?(text) then Guard::NonProduction
      when PRODUCTION.matches?(text)     then Guard::Production
      end
    end

    private def negate(guard : Guard?) : Guard?
      case guard
      when Guard::NonProduction then Guard::Production
      when Guard::Production    then Guard::NonProduction
      else                           guard
      end
    end

    private def name_pattern : Regex
      @name_pattern ||= Regex.new(secret_names)
    end
  end
end
