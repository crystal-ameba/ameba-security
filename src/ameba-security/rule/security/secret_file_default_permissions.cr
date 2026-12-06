module Ameba::Rule::Security
  # A rule that disallows creating files that hold a secret with default
  # permissions.
  #
  # A file created with the default mode can be read by other local users,
  # also when the program restricts it a moment later. The rule looks at the
  # name of the path: a variable, a method or a part of the path that contains
  # a secret name. This is an audit rule: it reports nothing by default.
  #
  # For example, this is considered invalid:
  #
  # ```
  # File.write(token_file, token)
  # File.write("config/secret.key", key, perm: 0o644)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # File.write(token_file, token, perm: 0o600)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/SecretFileDefaultPermissions:
  #   Enabled: true
  #   MinConfidence: Low
  #   SecretNames: [password, passwd, secret, token, credential, kubeconfig, id_rsa, private_key, .pem, .key]
  # ```
  #
  # Reference: [CWE-732](https://cwe.mitre.org/data/definitions/732.html)
  class SecretFileDefaultPermissions < Base
    properties do
      since_version "0.1.0"
      description "Disallows creating files that may hold a secret with default permissions"
      secret_names %w[password passwd secret token credential kubeconfig id_rsa private_key .pem .key], as: Array(String)
    end

    MSG = "File that may hold a secret is created with default permissions; pass `perm: 0o600`"

    WRITE             = Flow::CallPattern.parse("File.write")
    OPEN              = Flow::CallPattern.parse("File.open")
    JOIN              = Flow::CallPattern.parse("File.join")
    PERM_ARG          = "perm"
    MODE_ARG          = "mode"
    PERM_POSITION     = 2
    MODE_POSITION     = 1
    WRITE_MODE        = /[wa+]/
    GROUP_AND_OTHERS  = 0o077
    PUBLIC_MARKERS    = %w[public_key .pub]
    NOT_SECRET_SUFFIX = "_dir"
    NOT_SECRET_WORD   = "cache"
    EXTENSION_PREFIX  = "."
    EXTENSION_END     = "(?![a-z0-9])"
    MAX_DEPTH         = 3

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless creating?(node)
      return unless path = node.args.first?
      return unless permissive?(node)
      return unless secret_path?(path, frame)

      report(source, node, MSG, Confidence::Low)
    end

    private def creating?(call : Crystal::Call) : Bool
      return true if WRITE.matches?(call)
      return false unless OPEN.matches?(call)

      node = named_argument(call, MODE_ARG) || call.args[MODE_POSITION]?
      mode = node.as?(Crystal::StringLiteral).try(&.value)
      !mode.nil? && WRITE_MODE.matches?(mode)
    end

    private def permissive?(call : Crystal::Call) : Bool
      perm = named_argument(call, PERM_ARG) || call.args[PERM_POSITION]?
      return true unless perm
      return false unless perm.is_a?(Crystal::NumberLiteral)

      value = perm.value.to_i?(prefix: true, underscore: true)
      !value.nil? && (value & GROUP_AND_OTHERS) != 0
    end

    private def named_argument(call : Crystal::Call, name : String) : Crystal::ASTNode?
      call.named_args.try(&.find { |arg| arg.name == name }).try(&.value)
    end

    private def secret_path?(path : Crystal::ASTNode, frame : Flow::Frame) : Bool
      words = Array(String).new
      collect_words(path, frame, words, 0)
      return false if words.any? { |word| PUBLIC_MARKERS.any? { |marker| word.includes?(marker) } }

      words.any? { |word| secret_word?(word) }
    end

    private def secret_word?(word : String) : Bool
      return false if word.ends_with?(NOT_SECRET_SUFFIX) || word.includes?(NOT_SECRET_WORD)

      secret_names.any? { |name| names_secret?(word, name) }
    end

    private def names_secret?(word : String, name : String) : Bool
      return word.includes?(name) unless name.starts_with?(EXTENSION_PREFIX)

      word.matches?(Regex.new(Regex.escape(name) + EXTENSION_END))
    end

    private def collect_words(node : Crystal::ASTNode, frame : Flow::Frame, words : Array(String), depth : Int32) : Nil
      return if depth > MAX_DEPTH

      case node
      when Crystal::StringLiteral
        words << node.value.downcase
      when Crystal::InstanceVar, Crystal::Path
        words << node.to_s.downcase
      when Crystal::Var
        words << node.name.downcase
        collect_assigned_words(node, frame, words, depth)
      when Crystal::Call
        collect_call_words(node, frame, words, depth)
      else
        Flow.pieces(node).each { |piece| collect_words(piece, frame, words, depth + 1) unless piece.same?(node) }
      end
    end

    private def collect_assigned_words(variable : Crystal::Var, frame : Flow::Frame, words : Array(String), depth : Int32) : Nil
      assignments = frame.lookup(variable.name).try(&.assignments) || return
      assignments.each { |assignment| collect_words(assignment.value, assignment.frame, words, depth + 1) }
    end

    private def collect_call_words(call : Crystal::Call, frame : Flow::Frame, words : Array(String), depth : Int32) : Nil
      words << call.name.downcase
      call.obj.try { |receiver| collect_words(receiver, frame, words, depth + 1) }
      return unless JOIN.matches?(call) || Flow.concatenation?(call)

      call.args.each { |argument| collect_words(argument, frame, words, depth + 1) }
    end
  end
end
