require "../../support/bcrypt_password"
require "../../support/request_data"
require "../../support/secret_names"

module Ameba::Rule::Security
  # A rule that disallows comparing secrets with `==` or `!=`.
  #
  # A plain comparison stops at the first different byte, so the time it
  # takes depends on the secret.
  #
  # The rule reports a keyed digest (`OpenSSL::HMAC`) or a request value
  # compared with a secret as high confidence, a plain digest as medium
  # confidence, and a comparison with a secret-like name as low confidence.
  # A keyed digest compared with a member of a record that a lookup returned
  # (`LookupMethods`, as in `key = ApiKey.find!(id)` and `key.digest`) is
  # medium: the stored value is not chosen by the sender of the request.
  # A digest counts in its hex and Base64 forms too (`hexstring`,
  # `Base64.strict_encode`).
  # A secret is a value read from `ENV`, a constant or value with a secret
  # name, or the `Authorization` and `Proxy-Authorization` request headers
  # (a constant that holds a text literal is reported one level lower);
  # an instance variable alone is no evidence, and two request values
  # compared with each other are not reported. Secrets are found by naming
  # convention: `SecretNames` and `NotSecretNames` hold words that a project
  # can change. Files whose path matches `IgnoredPathPattern` (by default
  # lexers and parsers) are not checked at low confidence, and neither is a
  # comparison of two values with the same name (`item.token == token`),
  # which is a lookup far more often than a secret check. A
  # `Crypto::Subtle.constant_time_compare` call exempts only the comparison
  # of the same two values. A `Crypto::Bcrypt::Password` object on the left
  # side is not reported: it is not compared as text, and its `verify` method
  # is the right way to check a password. This covers a new object, a local
  # that only holds such objects, and a method of the project that returns one,
  # called on its type (`Vault.stored(hash)`) or without a receiver, when every
  # method with that name returns one and no dependency has the name. A member
  # like `user.password_hash` is reported, because the type of `user` is not
  # known. Only `==` and `!=` are covered, not `===`, `eql?`, `case`/`when` or
  # `includes?`. With default settings the rule reports the high confidence
  # shapes.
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
  #   SecretNames: [secret, password, passwd, pwd, pass, token, api_key, apikey, private_key, secret_key, signing_key, encryption_key, access_key, master_key, credential, credentials, salt, key_base, signature, hmac, csrf, digest, nonce]
  #   NotSecretNames: [ttl, max, limit, prefix, format, url, path, file, name, header, type, kind, id, size, length, count, email, issuer, audience, bytesize, line, method, host, scheme, version, origin, referer, accept, protocol]
  #   ChecksumNames: [checksum, sum, etag, e_tag, hsh, md5, sha1, sha256, sha512, fingerprint]
  #   IgnoredPathPattern: lexer|parser|scanner|syntax
  #   LookupMethods: [find, find?, find!, find_by, find_by?, find_by!]
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-208](https://cwe.mitre.org/data/definitions/208.html)
  class TimingUnsafeComparison < Base
    include Support::RequestData

    properties do
      since_version "0.1.0"
      description "Disallows comparing secrets with == or !="
      min_confidence :high, as: Confidence
      secret_names Support::SecretNames::DEFAULT_SECRET_WORDS + %w[signature hmac csrf digest nonce], as: Array(String)
      not_secret_names Support::SecretNames::DEFAULT_QUALIFIER_WORDS + %w[
        bytesize line method host scheme version origin referer accept protocol
      ], as: Array(String)
      checksum_names %w[checksum sum etag e_tag hsh md5 sha1 sha256 sha512 fingerprint], as: Array(String)
      ignored_path_pattern "lexer|parser|scanner|syntax"
      lookup_methods %w[find find? find! find_by find_by? find_by!], as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    MSG      = "This comparison may leak a secret through timing; use `Crypto::Subtle.constant_time_compare`"
    MSG_HIGH = "Secret compared with `==`; use `Crypto::Subtle.constant_time_compare`"

    COMPARISONS = %w[== !=]
    SAFE_CALL   = Flow::CallPattern.parse("Crypto::Subtle.constant_time_compare")

    KEYED_DIGESTS      = Flow::CallPatternSet.new(%w[OpenSSL::HMAC.digest OpenSSL::HMAC.hexdigest])
    ENCODERS           = Flow::CallPatternSet.new(%w[Base64.encode Base64.strict_encode Base64.urlsafe_encode])
    HEX_STRING         = "hexstring"
    DIGEST_METHODS     = %w[digest hexdigest base64digest]
    DIGEST_FINALIZERS  = %w[final hexfinal]
    DIGEST_UPDATERS    = %w[update <<]
    DIGEST_CONSTRUCTOR = "new"
    DIGEST_TYPES       = %w[Digest::MD5 Digest::SHA1 Digest::SHA256 Digest::SHA512 OpenSSL::Digest]

    INDEX_METHODS           = %w[[] []? fetch]
    PASSTHROUGH             = %w[not_nil! to_s strip chomp downcase upcase to_slice presence]
    SLICE_SUFFIXES          = %w[.to_slice .to_s .bytes]
    ENV_READERS             = %w[[] []? fetch]
    ENV_NAME                = "ENV"
    CREDENTIAL_HEADERS      = %w[authorization proxy-authorization]
    COMPARISON_OPERATOR_DEF = "=="

    @[YAML::Field(ignore: true)]
    private getter ignored_path_regex : Regex { Regex.new(ignored_path_pattern) }

    @[YAML::Field(ignore: true)]
    private getter matcher : Support::SecretNames::Matcher { Support::SecretNames::Matcher.new(secret_names, not_secret_names) }

    @[YAML::Field(ignore: true)]
    private getter tracer : Flow::Tracer { Flow::Tracer.new(request_sources) }

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless comparison?(node)
      return if equality_operator?(frame)

      left = node.obj.as(Crystal::ASTNode)
      right = node.args.first
      return if safely_compared?(left, right, frame)

      confidence = confidence_for(source, left, right, frame)
      return if confidence.nil? || confidence < min_confidence || Support::BcryptPassword.value?(left, frame, declarations(source))

      report(source, node, confidence.high? ? MSG_HIGH : MSG, confidence)
    end

    private def comparison?(node : Crystal::Call) : Bool
      node.name.in?(COMPARISONS) && !node.obj.nil? && node.args.size == 1
    end

    private def equality_operator?(frame : Flow::Frame) : Bool
      scope = frame.root.node
      scope.is_a?(Crystal::Def) && scope.name == COMPARISON_OPERATOR_DEF
    end

    private def safely_compared?(left : Crystal::ASTNode, right : Crystal::ASTNode, frame : Flow::Frame) : Bool
      collector = SafeCallCollector.new(frame)
      frame.unit.node.accept(collector)
      collector.calls.any? do |call|
        first, second = call.args[0]?, call.args[1]?
        next false unless first && second

        (same_value?(left, first, frame) && same_value?(right, second, frame)) ||
          (same_value?(left, second, frame) && same_value?(right, first, frame))
      end
    end

    private def same_value?(operand : Crystal::ASTNode, argument : Crystal::ASTNode, frame : Flow::Frame) : Bool
      value_forms(operand, frame).intersects?(value_forms(argument, frame))
    end

    private def value_forms(node : Crystal::ASTNode, frame : Flow::Frame) : Set(String)
      forms = Set{strip_conversion(node.to_s)}
      return forms unless node.is_a?(Crystal::Var)

      frame.lookup(node.name).try(&.assignments.each { |assignment| forms << strip_conversion(assignment.value.to_s) })
      forms
    end

    private def strip_conversion(text : String) : String
      SLICE_SUFFIXES.reduce(text) { |result, suffix| result.chomp(suffix) }
    end

    private def confidence_for(source, left : Crystal::ASTNode, right : Crystal::ASTNode, frame : Flow::Frame) : Confidence?
      return if ignored_operand?(left) || ignored_operand?(right)
      return if digest?(left, frame) && digest?(right, frame)

      [{left, right}, {right, left}].compact_map { |pair| pair_confidence(source, pair[0], pair[1], frame) }.max?
    end

    private def pair_confidence(source, subject : Crystal::ASTNode, other : Crystal::ASTNode, frame : Flow::Frame) : Confidence?
      return keyed_digest_confidence(other, frame) if keyed_digest?(subject, frame) && !Flow.constant?(other, frame)
      if confidence = request_against_secret(subject, other, frame)
        return confidence
      end
      return Confidence::Medium if plain_digest?(subject, frame) && comparable_with_digest?(other, frame)
      Confidence::Low if name_only?(source, subject, other, frame)
    end

    # The sender of the request does not choose the bytes of a digest that is stored with a record.
    private def keyed_digest_confidence(other : Crystal::ASTNode, frame : Flow::Frame) : Confidence
      stored = through_assignments(other, frame) { |value, scope| stored_member?(value, scope) }
      stored ? Confidence::Medium : Confidence::High
    end

    private def stored_member?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless node.is_a?(Crystal::Call) && node.args.empty? && node.named_args.nil? && node.block.nil?

      record = node.obj
      record.is_a?(Crystal::Var) && frame.assignments(record.name).any? { |assignment| lookup?(assignment.value) }
    end

    private def lookup?(node : Crystal::ASTNode) : Bool
      return lookup?(node.obj.as(Crystal::ASTNode)) if node.is_a?(Crystal::Call) && node.name.in?(PASSTHROUGH) && node.obj
      return lookup?(node.left) if node.is_a?(Crystal::Or)

      node.is_a?(Crystal::Call) && node.name.in?(lookup_methods)
    end

    private def name_only?(source, subject : Crystal::ASTNode, other : Crystal::ASTNode, frame : Flow::Frame) : Bool
      secret_named?(subject) && !Flow.constant?(other, frame) && !same_data_field?(subject, other) && !ignored_path?(source)
    end

    private def same_data_field?(subject : Crystal::ASTNode, other : Crystal::ASTNode) : Bool
      return false if subject.is_a?(Crystal::InstanceVar) || other.is_a?(Crystal::InstanceVar)

      final_name(subject).try(&.downcase) == final_name(other).try(&.downcase)
    end

    private def request_against_secret(subject : Crystal::ASTNode, other : Crystal::ASTNode, frame : Flow::Frame) : Confidence?
      reach = tracer.reach(other, frame)
      return if reach.try { |found| !found.route.through_call? }
      return unless secret_like?(other, frame) || (reach.nil? && carries_secret?(subject, other, frame))

      confidence = traced_confidence(tracer, subject, frame)
      literal_constant?(other, frame) ? confidence.try(&.lower) : confidence
    end

    # A text written in the source is a marker far more often than the secret of a deployment.
    private def literal_constant?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      node.is_a?(Crystal::Path) && frame.constants.resolve(node).is_a?(Crystal::StringLiteral)
    end

    private def carries_secret?(subject : Crystal::ASTNode, other : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false if Flow.constant?(other, frame)

      credential_header_value?(subject, frame) || secret_named?(subject)
    end

    private def comparable_with_digest?(other : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false if Flow.constant?(other, frame)

      name = final_name(other)
      name.nil? || !matcher.named?(name, checksum_names)
    end

    private def secret_like?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      secret_constant?(node) || env_read?(node, frame) || credential_header_value?(node, frame) || secret_named?(node)
    end

    private def credential_header_value?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      through_assignments(node, frame) { |value, _| credential_header?(value) }
    end

    private def credential_header?(node : Crystal::ASTNode) : Bool
      return false unless node.is_a?(Crystal::Call) && node.name.in?(INDEX_METHODS)
      return false unless node.obj.as?(Crystal::Call).try(&.name) == "headers"

      key = node.args.first?.as?(Crystal::StringLiteral)
      !key.nil? && key.value.downcase.in?(CREDENTIAL_HEADERS)
    end

    private def secret_constant?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::Path) && secret_name?(node.names.last)
    end

    private def env_read?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless node.is_a?(Crystal::Call) && node.name.in?(ENV_READERS)

      Flow.constant_named?(node.obj, ENV_NAME, frame)
    end

    private def secret_named?(node : Crystal::ASTNode) : Bool
      return node.expressions.any? { |expression| secret_named?(expression) } if node.is_a?(Crystal::StringInterpolation)

      name = final_name(node)
      !name.nil? && secret_name?(name)
    end

    private def secret_name?(name : String) : Bool
      matcher.secret?(name)
    end

    private def ignored_operand?(node : Crystal::ASTNode) : Bool
      name = final_name(node)
      return false unless name

      name.ends_with?('?') || matcher.qualified?(name)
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
      name.tr("-", "_")
    end

    private def digest?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      keyed_digest?(node, frame) || plain_digest?(node, frame)
    end

    private def keyed_digest?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      through_assignments(node, frame) { |value, scope| KEYED_DIGESTS.matches?(unencoded(value, scope), scope) }
    end

    private def plain_digest?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      through_assignments(node, frame) { |value, scope| plain_digest_call?(unencoded(value, scope), scope) }
    end

    private def unencoded(node : Crystal::ASTNode, frame : Flow::Frame) : Crystal::ASTNode
      return node unless node.is_a?(Crystal::Call)
      return node.obj || node if node.name == HEX_STRING
      return node.args.first? || node if ENCODERS.matches?(node, frame)

      node
    end

    private def plain_digest_call?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless node.is_a?(Crystal::Call)
      return false if KEYED_DIGESTS.matches?(node, frame)

      obj = node.obj
      return false unless obj

      case node.name
      when .in?(DIGEST_METHODS)    then digest_type?(obj, frame)
      when .in?(DIGEST_FINALIZERS) then digest_instance?(obj, frame)
      else                              false
      end
    end

    private def digest_instance?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      through_assignments(node, frame) { |value, scope| digest_construction?(value, scope) }
    end

    private def digest_construction?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless node.is_a?(Crystal::Call)

      obj = node.obj
      return false unless obj

      case node.name
      when DIGEST_CONSTRUCTOR    then digest_type?(obj, frame)
      when .in?(DIGEST_UPDATERS) then digest_construction?(obj, frame)
      else                            false
      end
    end

    private def digest_type?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      DIGEST_TYPES.any? { |name| Flow.constant_named?(node, name, frame) }
    end

    private def through_assignments(node : Crystal::ASTNode, frame : Flow::Frame, & : Crystal::ASTNode, Flow::Frame -> Bool) : Bool
      return true if yield node, frame
      return false unless node.is_a?(Crystal::Var)

      assignments = frame.assignments(node.name)
      assignments.any? { |assignment| yield assignment.value, assignment.frame }
    end

    private def ignored_path?(source) : Bool
      ignored_path_regex.matches?(source.path.to_s)
    end

    private class SafeCallCollector < Crystal::Visitor
      getter calls = Array(Crystal::Call).new

      def initialize(@frame : Flow::Frame)
      end

      def visit(node : Crystal::Call)
        @calls << node if SAFE_CALL.matches?(node, @frame)
        true
      end

      def visit(node : Crystal::ASTNode)
        true
      end
    end
  end
end
