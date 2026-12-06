require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows comparing secrets with `==` or `!=`.
  #
  # A plain comparison stops at the first different byte, so the time it
  # takes depends on the secret.
  #
  # The rule reports a keyed digest (`OpenSSL::HMAC`) or a request value
  # compared with a secret as high confidence, a plain digest as medium
  # confidence, and a comparison with a secret-like name as low confidence.
  #
  # For example, this is considered invalid:
  #
  # ```
  # if OpenSSL::HMAC.hexdigest(:sha256, key, body) != signature
  #   halt
  # end
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # expected = OpenSSL::HMAC.hexdigest(:sha256, key, body)
  # unless Crypto::Subtle.constant_time_compare(expected, signature)
  #   halt
  # end
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/TimingUnsafeComparison:
  #   Enabled: true
  #   MinConfidence: High
  #   SecretNames:
  #     - token
  #     - secret
  #     - signature
  #     - hmac
  #     - csrf
  #     - csrf_token
  #     - api_key
  #     - password
  #     - password_hash
  #     - digest
  #     - nonce
  #   IgnoredPathPattern: lexer|parser|token|scanner|syntax
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-208](https://cwe.mitre.org/data/definitions/208.html)
  class TimingUnsafeComparison < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows comparing secrets with == or !="
      secret_names %w[
        token secret signature hmac csrf csrf_token api_key password password_hash digest nonce
      ], as: Array(String)
      ignored_path_pattern "lexer|parser|token|scanner|syntax"
      extra_sources [] of String, as: Array(String)
    end

    MSG      = "This comparison may leak a secret through timing; use `Crypto::Subtle.constant_time_compare`"
    MSG_HIGH = "Secret compared with `==`; use `Crypto::Subtle.constant_time_compare`"

    COMPARISONS = %w[== !=]
    SAFE_CALL   = "constant_time_compare"

    KEYED_DIGESTS         = Flow::CallPatternSet.new(%w[HMAC.digest HMAC.hexdigest HMAC.base64digest])
    DIGEST_METHODS        = %w[digest hexdigest base64digest]
    DIGEST_FINALIZERS     = %w[final hexfinal]
    DIGEST_UPDATERS       = %w[update <<]
    DIGEST_CONSTRUCTOR    = "new"
    DIGEST_NAMESPACE      = "Digest"
    CHECKSUM_NAME_PATTERN = /checksum|sum|e_?tag|hsh|sha\d+|md5|fingerprint/

    INDEX_METHODS           = %w[[] []? fetch]
    PASSTHROUGH             = %w[not_nil! to_s strip chomp downcase upcase to_slice presence]
    ENV_READERS             = %w[[] []? fetch]
    EXCLUDED_SUFFIXES       = %w[size bytesize type kind id line name]
    METADATA_NAMES          = %w[method path host scheme version origin referer accept protocol]
    COMPARISON_OPERATOR_DEF = "=="

    @[YAML::Field(ignore: true)]
    @ignored_path_regex : Regex?

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless comparison?(node)
      return if exempt_scope?(frame)

      confidence = confidence_for(source, node.obj.as(Crystal::ASTNode), node.args.first, frame)
      return unless confidence

      report(source, node, confidence.high? ? MSG_HIGH : MSG, confidence)
    end

    private def comparison?(node : Crystal::Call) : Bool
      node.name.in?(COMPARISONS) && !node.obj.nil? && node.args.size == 1
    end

    private def exempt_scope?(frame : Flow::Frame) : Bool
      return true if frame.root.calls?(SAFE_CALL)

      scope = frame.root.node
      scope.is_a?(Crystal::Def) && scope.name == COMPARISON_OPERATOR_DEF
    end

    private def confidence_for(source, left : Crystal::ASTNode, right : Crystal::ASTNode, frame : Flow::Frame) : Confidence?
      return if ignored_operand?(left) || ignored_operand?(right)
      return if digest?(left, frame) && digest?(right, frame)

      [{left, right}, {right, left}].compact_map { |pair| pair_confidence(source, pair[0], pair[1], frame) }.max?
    end

    private def pair_confidence(source, subject : Crystal::ASTNode, other : Crystal::ASTNode, frame : Flow::Frame) : Confidence?
      return Confidence::High if keyed_digest?(subject, frame) && !Flow.constant?(other, frame)
      return Confidence::High if request_against_secret?(subject, other, frame)
      return Confidence::Medium if plain_digest?(subject, frame) && comparable_with_digest?(other, frame)
      Confidence::Low if name_only?(source, subject, other, frame)
    end

    private def name_only?(source, subject : Crystal::ASTNode, other : Crystal::ASTNode, frame : Flow::Frame) : Bool
      secret_named?(subject) && !Flow.constant?(other, frame) && !same_data_field?(subject, other) && !ignored_path?(source)
    end

    private def same_data_field?(subject : Crystal::ASTNode, other : Crystal::ASTNode) : Bool
      return false if subject.is_a?(Crystal::InstanceVar) || other.is_a?(Crystal::InstanceVar)

      final_name(subject) == final_name(other)
    end

    private def request_against_secret?(subject : Crystal::ASTNode, other : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless tracer.origin(subject, frame) && tracer.origin(other, frame).nil?

      secret_like?(other)
    end

    private def comparable_with_digest?(other : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false if Flow.constant?(other, frame)

      name = final_name(other)
      name.nil? || !name.matches?(CHECKSUM_NAME_PATTERN)
    end

    private def secret_like?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::InstanceVar) || secret_constant?(node) || env_read?(node) || secret_named?(node)
    end

    private def secret_constant?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::Path) && secret_name?(normalize(node.names.last))
    end

    private def env_read?(node : Crystal::ASTNode) : Bool
      return false unless node.is_a?(Crystal::Call) && node.name.in?(ENV_READERS)

      obj = node.obj
      obj.is_a?(Crystal::Path) && obj.names == ["ENV"]
    end

    private def secret_named?(node : Crystal::ASTNode) : Bool
      return node.expressions.any? { |expression| secret_named?(expression) } if node.is_a?(Crystal::StringInterpolation)

      name = final_name(node)
      !name.nil? && secret_name?(name)
    end

    private def secret_name?(name : String) : Bool
      secret_names.any? { |secret| name == secret || name.ends_with?("_#{secret}") }
    end

    private def ignored_operand?(node : Crystal::ASTNode) : Bool
      name = final_name(node)
      return false unless name

      name.ends_with?('?') || name.in?(METADATA_NAMES) || EXCLUDED_SUFFIXES.any? { |suffix| name == suffix || name.ends_with?("_#{suffix}") }
    end

    private def final_name(node : Crystal::ASTNode) : String?
      case node
      when Crystal::Var         then normalize(node.name)
      when Crystal::InstanceVar then normalize(node.name.lchop('@'))
      when Crystal::Cast        then final_name(node.obj)
      when Crystal::Call        then call_name(node)
      end
    end

    private def call_name(call : Crystal::Call) : String?
      obj = call.obj
      return normalize(call.name) if obj.nil?
      return final_name(obj) if call.name.in?(PASSTHROUGH)
      return normalize(call.name) unless call.name.in?(INDEX_METHODS)

      key = call.args.first?
      case key
      when Crystal::StringLiteral then normalize(key.value)
      when Crystal::SymbolLiteral then normalize(key.value)
      else                             final_name(obj)
      end
    end

    private def normalize(name : String) : String
      name.downcase.tr("-", "_")
    end

    private def digest?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      keyed_digest?(node, frame) || plain_digest?(node, frame)
    end

    private def keyed_digest?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      through_assignments(node, frame) { |value| value.is_a?(Crystal::Call) && KEYED_DIGESTS.matches?(value) }
    end

    private def plain_digest?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      through_assignments(node, frame) { |value| plain_digest_call?(value, frame) }
    end

    private def plain_digest_call?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless node.is_a?(Crystal::Call)
      return false if KEYED_DIGESTS.matches?(node)

      obj = node.obj
      return false unless obj

      case node.name
      when .in?(DIGEST_METHODS)    then digest_namespace?(obj)
      when .in?(DIGEST_FINALIZERS) then digest_instance?(obj, frame)
      else                              false
      end
    end

    private def digest_instance?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      through_assignments(node, frame) { |value| digest_construction?(value) }
    end

    private def digest_construction?(node : Crystal::ASTNode) : Bool
      return false unless node.is_a?(Crystal::Call)

      obj = node.obj
      return false unless obj

      case node.name
      when DIGEST_CONSTRUCTOR    then digest_namespace?(obj)
      when .in?(DIGEST_UPDATERS) then digest_construction?(obj)
      else                            false
      end
    end

    private def digest_namespace?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::Path) && node.names.any?(&.includes?(DIGEST_NAMESPACE))
    end

    private def through_assignments(node : Crystal::ASTNode, frame : Flow::Frame, & : Crystal::ASTNode -> Bool) : Bool
      return true if yield node
      return false unless node.is_a?(Crystal::Var)

      assignments = frame.lookup(node.name).try(&.assignments) || Array(Flow::Assignment).new
      assignments.any? { |assignment| yield assignment.value }
    end

    private def ignored_path?(source) : Bool
      ignored_path_regex.matches?(source.path)
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource)
    end

    private def ignored_path_regex : Regex
      @ignored_path_regex ||= Regex.new(ignored_path_pattern)
    end
  end
end
