require "../../support/file_calls"

module Ameba::Rule::Security
  # A rule that disallows creating files at a guessable path in a shared
  # temporary folder.
  #
  # Another local user who creates the path first, as a file or as a link,
  # makes the program write where that user chose.
  #
  # - Low: a name from `File.tempname`, which reserves nothing, and a fixed
  #   path under `/tmp`, `/var/tmp` or `Dir.tempdir`.
  #
  # A path inside a folder made with `Dir.mkdir` and a private mode, or with a
  # part from `Random::Secure` or `UUID.random`, is not reported.
  #
  # This is an audit rule and is disabled by default.
  #
  # For example, this is considered invalid:
  #
  # ```
  # path = File.tempname("report", ".txt")
  # File.write(path, data)
  # File.write(File.join(Dir.tempdir, "report.txt"), data)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # file = File.tempfile("report", ".txt")
  # file.print(data)
  # file.close
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/PredictableTempFile:
  #   Enabled: true
  #   AllowedPaths: []
  # ```
  #
  # Reference: [CWE-379](https://cwe.mitre.org/data/definitions/379.html)
  class PredictableTempFile < Base
    properties do
      since_version "0.1.0"
      description "Disallows creating files at a guessable path in a shared temporary folder"
      min_confidence :low, as: Confidence
      enabled false
      allowed_paths [] of String, as: Array(String)
    end

    MSG_TEMPNAME = "Name from `File.tempname` is not reserved before the file is created; use `File.tempfile`"
    MSG_LITERAL  = "Fixed path in a shared temp folder can be taken over by another local user; use `File.tempfile` or a private folder"

    TEMPNAME          = Flow::CallPattern.parse("File.tempname")
    TEMPDIR           = Flow::CallPattern.parse("Dir.tempdir")
    MKDIR             = Flow::CallPattern.parse("Dir.mkdir")
    SOCKET_SERVER     = Flow::CallPattern.parse("UNIXServer.new")
    RANDOM_UUID       = Flow::CallPattern.parse("UUID.random")
    SECURE_RANDOM     = "Random::Secure"
    RANDOM_ARG        = "random"
    UNSHARED_CREATORS = %w[File.tempfile Dir.mkdir FileUtils.mkdir]
    FIXED_ONLY        = %w[Dir.mkdir_p FileUtils.mkdir_p]
    SHARED_FOLDERS    = %w[/tmp /var/tmp]
    PATH_OPERATORS    = %w[/ join]
    PRIVATE_DIR_ARG   = "dir"
    MODE_ARG          = "mode"
    MODE_POSITION     =     1
    GROUP_AND_OTHERS  = 0o077
    MAX_DEPTH         =     3

    private enum Shape
      FixedPath
      GeneratedName
    end

    def test(source, node : Crystal::Call, scope : AST::Scope)
      return unless shape = shape_of(node, scope)

      report(source, node, shape.generated_name? ? MSG_TEMPNAME : MSG_LITERAL, Confidence::Low)
    end

    private def shape_of(call : Crystal::Call, scope : AST::Scope) : Shape?
      paths, fixed_only = created_paths(call, scope)
      return if paths.empty?

      shape = strongest(paths) { |path| classify(path, scope, 0) }
      return shape unless fixed_only

      shape if shape.try(&.fixed_path?)
    end

    private def created_paths(call : Crystal::Call, scope : AST::Scope) : {Array(Crystal::ASTNode), Bool}
      entry = Support::FileCalls.find_variable(call, scope)
      return {socket_paths(call, scope), false} unless entry
      return {Array(Crystal::ASTNode).new, false} unless creating?(entry)

      {entry.destinations(call), entry.name.in?(FIXED_ONLY)}
    end

    private def creating?(entry : Support::FileCalls::Entry) : Bool
      (entry.kind.write? || entry.kind.move?) && !entry.name.in?(UNSHARED_CREATORS)
    end

    private def socket_paths(call : Crystal::Call, scope : AST::Scope) : Array(Crystal::ASTNode)
      SOCKET_SERVER.matches?(call, scope) ? call.args.first(1) : Array(Crystal::ASTNode).new
    end

    private def classify(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32) : Shape?
      return if depth > MAX_DEPTH
      return classify_variable(node, scope, depth) if node.is_a?(Crystal::Var)
      return generated_name(node, scope) if node.is_a?(Crystal::Call) && TEMPNAME.matches?(node, scope)

      pieces = pieces_of(node, scope)
      return classify_pieces(pieces, scope, depth) if pieces

      Shape::FixedPath if shared_literal?(node)
    end

    private def classify_variable(variable : Crystal::Var, scope : AST::Scope, depth : Int32) : Shape?
      return if private_directory?(variable.name, scope)

      strongest(scope.assignments(variable.name)) { |assignment| classify(assignment.value, assignment.scope, depth + 1) }
    end

    private def classify_pieces(pieces : Array(Crystal::ASTNode), scope : AST::Scope, depth : Int32) : Shape?
      nested = strongest(pieces) { |piece| classify_piece(piece, scope, depth + 1) }
      return nested if nested.try(&.generated_name?)
      return nested if pieces.flat_map { |piece| Flow.pieces(piece) }.any? { |piece| unguessable?(piece, scope, depth) }

      pieces.first?.try { |piece| shared_folder?(piece, scope, depth) } ? Shape::FixedPath : nested
    end

    private def classify_piece(piece : Crystal::ASTNode, scope : AST::Scope, depth : Int32) : Shape?
      return if piece.is_a?(Crystal::StringLiteral)

      classify(piece, scope, depth)
    end

    private def pieces_of(node : Crystal::ASTNode, scope : AST::Scope) : Array(Crystal::ASTNode)?
      return Flow.pieces(node) if Flow.composed?(node)
      return unless node.is_a?(Crystal::Call)
      return node.args if Support::PathChecks::BUILDERS.matches?(node, scope)

      obj = node.obj
      [obj, node.args.first] of Crystal::ASTNode if obj && node.args.size == 1 && node.name.in?(PATH_OPERATORS) && path_value?(obj, scope)
    end

    private def path_value?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      return false unless node.is_a?(Crystal::Call)
      return true if Support::PathChecks::CONSTRUCTORS.matches?(node, scope)

      obj = node.obj
      !obj.nil? && node.name.in?(PATH_OPERATORS) && path_value?(obj, scope)
    end

    private def unguessable?(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32) : Bool
      return false if depth > MAX_DEPTH
      return secure_random?(node, scope) if node.is_a?(Crystal::Call)
      return false unless node.is_a?(Crystal::Var)

      assignments = scope.assignments(node.name)
      assignments.any? { |assignment| unguessable?(assignment.value, assignment.scope, depth + 1) }
    end

    private def secure_random?(call : Crystal::Call, scope : AST::Scope) : Bool
      return true if Flow.constant_named?(call.obj, SECURE_RANDOM, scope)

      RANDOM_UUID.matches?(call, scope) && default_random?(call)
    end

    private def default_random?(call : Crystal::Call) : Bool
      named = call.named_args.try(&.any? { |argument| argument.name == RANDOM_ARG }) || false
      call.args.empty? && !named
    end

    private def shared_folder?(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32) : Bool
      return false if depth > MAX_DEPTH
      return shared_literal?(node) if node.is_a?(Crystal::StringLiteral)
      return true if node.is_a?(Crystal::Call) && TEMPDIR.matches?(node, scope)
      return shared_variable?(node, scope, depth) if node.is_a?(Crystal::Var)

      pieces = pieces_of(node, scope)
      !pieces.nil? && pieces.first?.try { |piece| shared_folder?(piece, scope, depth + 1) } == true
    end

    private def shared_variable?(variable : Crystal::Var, scope : AST::Scope, depth : Int32) : Bool
      return false if private_directory?(variable.name, scope)

      assignments = scope.assignments(variable.name)
      assignments.any? { |assignment| shared_folder?(assignment.value, assignment.scope, depth + 1) }
    end

    private def strongest(items : Enumerable, &) : Shape?
      result = nil.as(Shape?)
      items.each do |item|
        found = yield item
        result = found if found && (result.nil? || found > result)
      end
      result
    end

    private def generated_name(call : Crystal::Call, scope : AST::Scope) : Shape?
      folder = call.named_args.try(&.find { |argument| argument.name == PRIVATE_DIR_ARG }).try(&.value)
      return Shape::GeneratedName unless folder

      Shape::GeneratedName if shared_folder?(folder, scope, 0)
    end

    private def shared_literal?(node : Crystal::ASTNode) : Bool
      return false unless node.is_a?(Crystal::StringLiteral)

      value = node.value
      shared_prefix?(value) && allowed_paths.none? { |allowed| value.starts_with?(allowed) }
    end

    private def shared_prefix?(value : String) : Bool
      SHARED_FOLDERS.any? { |folder| value == folder || value.starts_with?("#{folder}/") }
    end

    private def private_directory?(name : String, scope : AST::Scope) : Bool
      finder = PrivateDirectoryFinder.new(name, scope)
      scope.unit.node.accept(finder)
      finder.found?
    end

    private class PrivateDirectoryFinder < Crystal::Visitor
      getter? found = false

      def initialize(@name : String, @scope : AST::Scope)
      end

      def visit(node : Crystal::Call) : Bool
        @found = true if private_mkdir?(node)
        true
      end

      def visit(node : Crystal::ASTNode) : Bool
        true
      end

      private def private_mkdir?(call : Crystal::Call) : Bool
        return false unless MKDIR.matches?(call, @scope)

        target = call.args.first?
        target.is_a?(Crystal::Var) && target.name == @name && private_mode?(call)
      end

      private def private_mode?(call : Crystal::Call) : Bool
        mode = call.named_args.try(&.find { |argument| argument.name == MODE_ARG }).try(&.value) || call.args[MODE_POSITION]?
        value = mode.as?(Crystal::NumberLiteral).try(&.value.to_i?)
        !value.nil? && value & GROUP_AND_OTHERS == 0
      end
    end
  end
end
