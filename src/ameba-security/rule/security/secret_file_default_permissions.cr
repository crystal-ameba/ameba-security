require "../../support/secret_names"

module Ameba::Rule::Security
  # A rule that disallows creating files and folders that hold a secret with
  # default permissions.
  #
  # `File.new`, `File.open` and `File.write` give a new file the mode `0o644`
  # and `Dir.mkdir` gives a new folder `0o777`, so other local users can read
  # what is stored.
  #
  # - Low: a path with a secret word in a variable, a method or a part of it,
  #   created without a permission that excludes group and others.
  #
  # Secrets are found by name: `SecretNames` and `NotSecretNames` hold words
  # that a project can change. A path built in another method is not followed.
  # A file that the same method passes to `File.chmod` with such a permission
  # is not reported. In a name such as `"upload-#{token}.png"` the value after
  # other text is not read as a secret word.
  #
  # This is an audit rule and is disabled by default.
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
  #   SecretNames: [secret, password, passwd, pwd, pass, token, api_key, apikey, private_key, secret_key, signing_key, encryption_key, access_key, master_key, credential, credentials, salt, key_base, kubeconfig, id_rsa, .pem, .key]
  #   NotSecretNames: [dir, directory, folder, .pub, public_key]
  # ```
  #
  # Reference: [CWE-732](https://cwe.mitre.org/data/definitions/732.html)
  class SecretFileDefaultPermissions < Base
    properties do
      since_version "0.1.0"
      description "Disallows creating files that may hold a secret with default permissions"
      min_confidence :low, as: Confidence
      enabled false
      secret_names Support::SecretNames::DEFAULT_SECRET_WORDS + %w[kubeconfig id_rsa .pem .key], as: Array(String)
      not_secret_names %w[dir directory folder .pub public_key], as: Array(String)
    end

    MSG = "File that may hold a secret is created with default permissions; pass a mode without group and other bits, such as `0o600`"

    record Sink, pattern : Flow::CallPattern, permission : String, position : Int32, folder : Bool = false, mode_position : Int32? = nil

    SINKS = [
      Sink.new(Flow::CallPattern.parse("File.write"), "perm", 2),
      Sink.new(Flow::CallPattern.parse("File.open"), "perm", 2, mode_position: 1),
      Sink.new(Flow::CallPattern.parse("File.new"), "perm", 2, mode_position: 1),
      Sink.new(Flow::CallPattern.parse("Dir.mkdir"), "mode", 1, folder: true),
      Sink.new(Flow::CallPattern.parse("Dir.mkdir_p"), "mode", 1, folder: true),
    ]

    CHMOD            = Flow::CallPattern.parse("File.chmod")
    CHMOD_POSITION   = 1
    MODE_ARG         = "mode"
    CREATING_MODE    = /\A[wa]/
    GROUP_AND_OTHERS = 0o077
    PERMISSIONS_TYPE = "File::Permissions"
    PERMISSION_BITS  = {
      "None"         => 0o000,
      "OtherExecute" => 0o001,
      "OtherWrite"   => 0o002,
      "OtherRead"    => 0o004,
      "OtherAll"     => 0o007,
      "GroupExecute" => 0o010,
      "GroupWrite"   => 0o020,
      "GroupRead"    => 0o040,
      "GroupAll"     => 0o070,
      "OwnerExecute" => 0o100,
      "OwnerWrite"   => 0o200,
      "OwnerRead"    => 0o400,
      "OwnerAll"     => 0o700,
      "All"          => 0o777,
    }
    COMBINE           = "|"
    CONSTRUCTOR       = "new"
    JOIN              = Flow::CallPattern.parse("File.join")
    PATH_COMPOSITIONS = %w[join / +]
    PATH_CONSTRUCTORS = %w[new []]
    PATH_TYPE         = "Path"
    PATH_SEPARATOR    = '/'
    MAX_DEPTH         = 4

    @[YAML::Field(ignore: true)]
    private getter file_matcher : Support::SecretNames::Matcher { Support::SecretNames::Matcher.new(secret_names, not_secret_names) }

    @[YAML::Field(ignore: true)]
    private getter folder_matcher : Support::SecretNames::Matcher { Support::SecretNames::Matcher.new(secret_names) }

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless sink = SINKS.find(&.pattern.matches?(node, frame))
      return unless creating?(node, sink)
      return unless path = node.args.first?
      return unless permissive?(node, sink, frame)
      return unless secret_path?(path, matcher(sink), frame)
      return if restricted_afterwards?(path, frame)

      report(source, node, MSG, Confidence::Low)
    end

    private def creating?(call : Crystal::Call, sink : Sink) : Bool
      position = sink.mode_position
      return true unless position

      node = named_argument(call, MODE_ARG) || call.args[position]?
      mode = node.as?(Crystal::StringLiteral).try(&.value)
      !mode.nil? && CREATING_MODE.matches?(mode.scrub)
    end

    private def permissive?(call : Crystal::Call, sink : Sink, frame : Flow::Frame) : Bool
      permission = named_argument(call, sink.permission) || call.args[sink.position]?
      return true unless permission

      bits = permission_bits(permission, frame)
      !bits.nil? && (bits & GROUP_AND_OTHERS) != 0
    end

    private def restricted_afterwards?(path : Crystal::ASTNode, frame : Flow::Frame) : Bool
      target = path.to_s
      Flow::NodeFinder.found_in?(frame.unit.node) do |node|
        next false unless node.is_a?(Crystal::Call) && CHMOD.matches?(node, frame) && node.args.first?.to_s == target

        bits = node.args[CHMOD_POSITION]?.try { |permission| permission_bits(permission, frame) }
        !bits.nil? && (bits & GROUP_AND_OTHERS) == 0
      end
    end

    private def named_argument(call : Crystal::Call, name : String) : Crystal::ASTNode?
      call.named_args.try(&.find { |arg| arg.name == name }).try(&.value)
    end

    private def permission_bits(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32 = 0) : Int32?
      return if depth > MAX_DEPTH

      case value = frame.constants.resolve(node)
      when Crystal::NumberLiteral then value.value.to_i?(prefix: true, underscore: true)
      when Crystal::Path          then flag_bits(value, frame)
      when Crystal::Call          then call_bits(value, frame, depth)
      when Crystal::Var           then variable_bits(value, frame, depth)
      end
    end

    private def flag_bits(node : Crystal::Path, frame : Flow::Frame) : Int32?
      PERMISSION_BITS.each do |name, bits|
        return bits if Flow.constant_named?(node, "#{PERMISSIONS_TYPE}::#{name}", frame)
      end
    end

    private def call_bits(call : Crystal::Call, frame : Flow::Frame, depth : Int32) : Int32?
      obj = call.obj
      return unless obj && call.args.size == 1

      case call.name
      when CONSTRUCTOR
        permission_bits(call.args.first, frame, depth + 1) if Flow.constant_named?(obj, PERMISSIONS_TYPE, frame)
      when COMBINE
        combined_bits(obj, call.args.first, frame, depth)
      end
    end

    private def combined_bits(left : Crystal::ASTNode, right : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Int32?
      first = permission_bits(left, frame, depth + 1) || return
      second = permission_bits(right, frame, depth + 1) || return
      first | second
    end

    private def variable_bits(variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : Int32?
      assignments = frame.assignments(variable.name)
      return if assignments.empty?

      total = 0
      assignments.each do |assignment|
        bits = permission_bits(assignment.value, assignment.frame, depth + 1) || return
        total |= bits
      end
      total
    end

    private def secret_path?(path : Crystal::ASTNode, matcher : Support::SecretNames::Matcher, frame : Flow::Frame) : Bool
      names = Array(String).new
      collect_names(path, frame, names, 0)
      names.any? { |name| matcher.secret?(name) }
    end

    private def collect_names(node : Crystal::ASTNode, frame : Flow::Frame, names : Array(String), depth : Int32) : Nil
      return if depth > MAX_DEPTH

      case node
      when Crystal::StringLiteral
        names.concat(node.value.split(PATH_SEPARATOR, remove_empty: true))
      when Crystal::InstanceVar, Crystal::Path
        names << node.to_s
      when Crystal::Var
        names << node.name
        collect_assigned_names(node, frame, names, depth)
      when Crystal::Call
        collect_call_names(node, frame, names, depth)
      when Crystal::StringInterpolation
        collect_interpolated_names(node, frame, names, depth)
      else
        Flow.pieces(node).each { |piece| collect_names(piece, frame, names, depth + 1) unless piece.same?(node) }
      end
    end

    # A value after other text of the same path component only makes the name unique.
    private def collect_interpolated_names(node : Crystal::StringInterpolation, frame : Flow::Frame, names : Array(String), depth : Int32) : Nil
      leading = true
      node.expressions.each do |piece|
        if piece.is_a?(Crystal::StringLiteral)
          names.concat(piece.value.split(PATH_SEPARATOR, remove_empty: true))
          leading = piece.value.ends_with?(PATH_SEPARATOR)
        else
          collect_names(piece, frame, names, depth + 1) if leading
          leading = false
        end
      end
    end

    private def collect_assigned_names(variable : Crystal::Var, frame : Flow::Frame, names : Array(String), depth : Int32) : Nil
      frame.assignments(variable.name).each { |assignment| collect_names(assignment.value, assignment.frame, names, depth + 1) }
    end

    private def collect_call_names(call : Crystal::Call, frame : Flow::Frame, names : Array(String), depth : Int32) : Nil
      names << call.name
      call.obj.try { |receiver| collect_names(receiver, frame, names, depth + 1) }
      return unless path_composition?(call, frame)

      call.args.each { |argument| collect_names(argument, frame, names, depth + 1) }
    end

    private def path_composition?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return true if JOIN.matches?(call, frame) || Flow.concatenation?(call)
      obj = call.obj
      return false unless obj

      call.name.in?(PATH_COMPOSITIONS) || (call.name.in?(PATH_CONSTRUCTORS) && Flow.constant_named?(obj, PATH_TYPE, frame))
    end

    private def matcher(sink : Sink) : Support::SecretNames::Matcher
      sink.folder ? folder_matcher : file_matcher
    end
  end
end
