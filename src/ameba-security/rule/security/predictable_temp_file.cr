require "./file_calls"

module Ameba::Rule::Security
  # A rule that disallows creating files at a guessable path in a shared
  # temporary folder.
  #
  # `File.tempname` only invents a name and creates nothing, so the file is
  # written later without a check that the path is new. A fixed path under
  # `/tmp`, `/var/tmp` or `Dir.tempdir` can be known in advance. Another local
  # user who creates the path first, as a file or as a link, makes the program
  # write where that user chose. A folder made with `Dir.mkdir` and a literal
  # mode that gives nothing to group and others is private. A `dir:` argument
  # decides nothing by itself: the name is placed in that folder, so it counts
  # only when the folder is a shared one. A path with a part from
  # `Random::Secure` or from `UUID.random` with its default generator cannot be
  # guessed and is not reported.
  # This is an audit rule: both shapes have low confidence, so it reports
  # nothing by default.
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
  # YAML configuration example, with the level a user sets to see the reports:
  #
  # ```
  # Security/PredictableTempFile:
  #   Enabled: true
  #   MinConfidence: Low
  #   AllowedPaths: []
  # ```
  #
  # Reference: [CWE-379](https://cwe.mitre.org/data/definitions/379.html)
  #
  # Docs: [File](https://crystal-lang.org/api/latest/File.html), [Dir](https://crystal-lang.org/api/latest/Dir.html), [UNIXServer](https://crystal-lang.org/api/latest/UNIXServer.html)
  class PredictableTempFile < Base
    properties do
      since_version "0.1.0"
      description "Disallows creating files at a guessable path in a shared temporary folder"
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
    PATH_BUILDERS     = Flow::CallPatternSet.new(%w[File.join Path.[] Path.new])
    PATH_CONSTRUCTORS = Flow::CallPatternSet.new(%w[Path.[] Path.new])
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

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless shape = shape_of(node, frame)

      report(source, node, shape.generated_name? ? MSG_TEMPNAME : MSG_LITERAL, Confidence::Low)
    end

    private def shape_of(call : Crystal::Call, frame : Flow::Frame) : Shape?
      paths, fixed_only = created_paths(call, frame)
      return if paths.empty?

      shape = strongest(paths) { |path| classify(path, frame, 0) }
      return shape unless fixed_only

      shape if shape.try(&.fixed_path?)
    end

    private def created_paths(call : Crystal::Call, frame : Flow::Frame) : {Array(Crystal::ASTNode), Bool}
      entry = FileCalls.lookup(call, frame)
      return {socket_paths(call, frame), false} unless entry
      return {Array(Crystal::ASTNode).new, false} unless creating?(entry)

      {entry.destinations(call), entry.name.in?(FIXED_ONLY)}
    end

    private def creating?(entry : FileCalls::Entry) : Bool
      (entry.kind.write? || entry.kind.move?) && !entry.name.in?(UNSHARED_CREATORS)
    end

    private def socket_paths(call : Crystal::Call, frame : Flow::Frame) : Array(Crystal::ASTNode)
      SOCKET_SERVER.matches?(call, frame) ? call.args.first(1) : Array(Crystal::ASTNode).new
    end

    private def classify(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Shape?
      return if depth > MAX_DEPTH
      return classify_variable(node, frame, depth) if node.is_a?(Crystal::Var)
      return generated_name(node, frame) if node.is_a?(Crystal::Call) && TEMPNAME.matches?(node, frame)

      pieces = pieces_of(node, frame)
      return classify_pieces(pieces, frame, depth) if pieces

      Shape::FixedPath if shared_literal?(node)
    end

    private def classify_variable(variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : Shape?
      assignments = frame.lookup(variable.name).try(&.assignments)
      return unless assignments
      return if private_directory?(variable.name, frame)

      strongest(assignments) { |assignment| classify(assignment.value, assignment.frame, depth + 1) }
    end

    private def classify_pieces(pieces : Array(Crystal::ASTNode), frame : Flow::Frame, depth : Int32) : Shape?
      nested = strongest(pieces) { |piece| classify_piece(piece, frame, depth + 1) }
      return nested if nested.try(&.generated_name?)
      return nested if pieces.flat_map { |piece| Flow.pieces(piece) }.any? { |piece| unguessable?(piece, frame, depth) }

      pieces.first?.try { |piece| shared_folder?(piece, frame, depth) } ? Shape::FixedPath : nested
    end

    private def classify_piece(piece : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Shape?
      return if piece.is_a?(Crystal::StringLiteral)

      classify(piece, frame, depth)
    end

    private def pieces_of(node : Crystal::ASTNode, frame : Flow::Frame) : Array(Crystal::ASTNode)?
      return Flow.pieces(node) if Flow.composed?(node)
      return unless node.is_a?(Crystal::Call)
      return node.args if PATH_BUILDERS.matches?(node, frame)

      obj = node.obj
      [obj, node.args.first] of Crystal::ASTNode if obj && node.args.size == 1 && node.name.in?(PATH_OPERATORS) && path_value?(obj, frame)
    end

    private def path_value?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless node.is_a?(Crystal::Call)
      return true if PATH_CONSTRUCTORS.matches?(node, frame)

      obj = node.obj
      !obj.nil? && node.name.in?(PATH_OPERATORS) && path_value?(obj, frame)
    end

    private def unguessable?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH
      return secure_random?(node, frame) if node.is_a?(Crystal::Call)
      return false unless node.is_a?(Crystal::Var)

      assignments = frame.lookup(node.name).try(&.assignments) || Array(Flow::Assignment).new
      assignments.any? { |assignment| unguessable?(assignment.value, assignment.frame, depth + 1) }
    end

    private def secure_random?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return true if Flow.constant_named?(call.obj, SECURE_RANDOM, frame)

      RANDOM_UUID.matches?(call, frame) && default_random?(call)
    end

    private def default_random?(call : Crystal::Call) : Bool
      named = call.named_args.try(&.any? { |argument| argument.name == RANDOM_ARG }) || false
      call.args.empty? && !named
    end

    private def shared_folder?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH
      return shared_literal?(node) if node.is_a?(Crystal::StringLiteral)
      return true if node.is_a?(Crystal::Call) && TEMPDIR.matches?(node, frame)
      return shared_variable?(node, frame, depth) if node.is_a?(Crystal::Var)

      pieces = pieces_of(node, frame)
      !pieces.nil? && pieces.first?.try { |piece| shared_folder?(piece, frame, depth + 1) } == true
    end

    private def shared_variable?(variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : Bool
      return false if private_directory?(variable.name, frame)

      assignments = frame.lookup(variable.name).try(&.assignments) || Array(Flow::Assignment).new
      assignments.any? { |assignment| shared_folder?(assignment.value, assignment.frame, depth + 1) }
    end

    private def strongest(items : Enumerable, &) : Shape?
      result = nil.as(Shape?)
      items.each do |item|
        found = yield item
        result = found if found && (result.nil? || found > result)
      end
      result
    end

    private def generated_name(call : Crystal::Call, frame : Flow::Frame) : Shape?
      folder = call.named_args.try(&.find { |argument| argument.name == PRIVATE_DIR_ARG }).try(&.value)
      return Shape::GeneratedName unless folder

      Shape::GeneratedName if shared_folder?(folder, frame, 0)
    end

    private def shared_literal?(node : Crystal::ASTNode) : Bool
      return false unless node.is_a?(Crystal::StringLiteral)

      value = node.value
      shared_prefix?(value) && allowed_paths.none? { |allowed| value.starts_with?(allowed) }
    end

    private def shared_prefix?(value : String) : Bool
      SHARED_FOLDERS.any? { |folder| value == folder || value.starts_with?("#{folder}/") }
    end

    private def private_directory?(name : String, frame : Flow::Frame) : Bool
      finder = PrivateDirectoryFinder.new(name, frame)
      frame.unit.node.accept(finder)
      finder.found?
    end

    private class PrivateDirectoryFinder < Crystal::Visitor
      getter? found = false

      def initialize(@name : String, @frame : Flow::Frame)
      end

      def visit(node : Crystal::Call) : Bool
        @found = true if private_mkdir?(node)
        true
      end

      def visit(node : Crystal::ASTNode) : Bool
        true
      end

      private def private_mkdir?(call : Crystal::Call) : Bool
        return false unless MKDIR.matches?(call, @frame)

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
