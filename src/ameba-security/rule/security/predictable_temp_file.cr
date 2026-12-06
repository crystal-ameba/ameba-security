module Ameba::Rule::Security
  # A rule that disallows creating files at a guessable path in a shared
  # temporary folder.
  #
  # `File.tempname` only invents a name and creates nothing, so the file is
  # written later without a check that the path is new. A fixed path under
  # `/tmp` can be known in advance. Another local user who creates the path
  # first, as a file or as a link, makes the program write where that user
  # chose. This is an audit rule: both shapes have low confidence, so it
  # reports nothing by default.
  #
  # For example, this is considered invalid:
  #
  # ```
  # path = File.tempname("report", ".txt")
  # File.write(path, data)
  # File.write("/tmp/report.txt", data)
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
  #   MinConfidence: Low
  #   AllowedPaths: []
  # ```
  #
  # Reference: [CWE-379](https://cwe.mitre.org/data/definitions/379.html)
  class PredictableTempFile < Base
    properties do
      since_version "0.1.0"
      description "Disallows creating files at a guessable path in a shared temporary folder"
      allowed_paths [] of String, as: Array(String)
    end

    MSG_TEMPNAME = "Name from `File.tempname` is not reserved before the file is created; use `File.tempfile`"
    MSG_LITERAL  = "Fixed path in a shared temp folder can be taken over by another local user; use `File.tempfile` or a private folder"

    TEMPNAME         = Flow::CallPattern.parse("File.tempname")
    MKDIR            = Flow::CallPattern.parse("Dir.mkdir")
    MKDIR_P          = Flow::CallPattern.parse("Dir.mkdir_p")
    FILE_JOIN        = Flow::CallPattern.parse("File.join")
    OPEN             = Flow::CallPattern.parse("File.open")
    SYMLINK          = Flow::CallPattern.parse("File.symlink")
    FIRST_PATH_SINKS = Flow::CallPatternSet.new(%w[File.write File.open File.touch File.chmod FileUtils.touch UNIXServer.new])
    SHARED_FOLDERS   = %w[/tmp/ /var/tmp/]
    WRITE_MODE       = /[wa+]/
    PRIVATE_DIR_ARG  = "dir"
    MODE_ARG         = "mode"
    MODE_POSITION    = 1
    MAX_DEPTH        = 3

    private enum Shape
      FixedPath
      GeneratedName
    end

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless shape = shape_of(node, frame)

      report(source, node, shape.generated_name? ? MSG_TEMPNAME : MSG_LITERAL, Confidence::Low)
    end

    private def shape_of(call : Crystal::Call, frame : Flow::Frame) : Shape?
      paths = path_arguments(call)
      return if paths.empty?

      shape = strongest(paths) { |path| classify(path, frame, 0) }
      return shape unless MKDIR_P.matches?(call)

      shape if shape.try(&.fixed_path?)
    end

    private def path_arguments(call : Crystal::Call) : Array(Crystal::ASTNode)
      if MKDIR_P.matches?(call)
        call.args.first(1)
      elsif SYMLINK.matches?(call)
        call.args.first(2)
      elsif FIRST_PATH_SINKS.matches?(call) && creating?(call)
        call.args.first(1)
      else
        Array(Crystal::ASTNode).new
      end
    end

    private def creating?(call : Crystal::Call) : Bool
      return true unless OPEN.matches?(call)

      mode = open_mode(call)
      !mode.nil? && WRITE_MODE.matches?(mode)
    end

    private def open_mode(call : Crystal::Call) : String?
      node = call.named_args.try(&.find { |arg| arg.name == MODE_ARG }).try(&.value) || call.args[MODE_POSITION]?
      node.as?(Crystal::StringLiteral).try(&.value)
    end

    private def classify(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Shape?
      return if depth > MAX_DEPTH

      case node
      when Crystal::Var
        classify_variable(node, frame, depth)
      when Crystal::Call
        classify_call(node, frame, depth)
      else
        classify_composition(node, frame, depth)
      end
    end

    private def classify_variable(variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : Shape?
      assignments = frame.lookup(variable.name).try(&.assignments)
      return unless assignments
      return if private_directory?(variable.name, frame)

      strongest(assignments) { |assignment| classify(assignment.value, assignment.frame, depth + 1) }
    end

    private def classify_call(call : Crystal::Call, frame : Flow::Frame, depth : Int32) : Shape?
      return generated_name(call) if TEMPNAME.matches?(call)
      return classify_pieces(Flow.pieces(call), frame, depth) if Flow.concatenation?(call)
      return unless FILE_JOIN.matches?(call)

      classify_pieces(call.args, frame, depth)
    end

    private def classify_composition(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Shape?
      return fixed_path(node) unless Flow.composed?(node)

      pieces = Flow.pieces(node)
      classify_pieces(pieces, frame, depth)
    end

    private def classify_pieces(pieces : Array(Crystal::ASTNode), frame : Flow::Frame, depth : Int32) : Shape?
      nested = strongest(pieces) { |piece| classify_piece(piece, frame, depth + 1) }
      return nested if nested.try(&.generated_name?)

      pieces.first?.try { |piece| shared_folder_literal?(piece) } ? Shape::FixedPath : nested
    end

    private def classify_piece(piece : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Shape?
      return if piece.is_a?(Crystal::StringLiteral)

      classify(piece, frame, depth)
    end

    private def strongest(items : Enumerable, &) : Shape?
      result = nil.as(Shape?)
      items.each do |item|
        found = yield item
        result = found if found && (result.nil? || found > result)
      end
      result
    end

    private def generated_name(call : Crystal::Call) : Shape?
      return if call.named_args.try(&.any? { |arg| arg.name == PRIVATE_DIR_ARG })

      Shape::GeneratedName
    end

    private def fixed_path(node : Crystal::ASTNode) : Shape?
      Shape::FixedPath if shared_folder_literal?(node)
    end

    private def shared_folder_literal?(node : Crystal::ASTNode) : Bool
      return false unless node.is_a?(Crystal::StringLiteral)

      value = node.value
      SHARED_FOLDERS.any? { |folder| value.starts_with?(folder) } && allowed_paths.none? { |allowed| value.starts_with?(allowed) }
    end

    private def private_directory?(name : String, frame : Flow::Frame) : Bool
      finder = PrivateDirectoryFinder.new(name)
      frame.root.node.accept(finder)
      finder.found?
    end

    private class PrivateDirectoryFinder < Crystal::Visitor
      getter? found = false

      def initialize(@name : String)
      end

      def visit(node : Crystal::Call) : Bool
        @found = true if private_mkdir?(node)
        true
      end

      def visit(node : Crystal::ASTNode) : Bool
        true
      end

      private def private_mkdir?(call : Crystal::Call) : Bool
        return false unless MKDIR.matches?(call) && call.args.size > 1

        target = call.args.first
        target.is_a?(Crystal::Var) && target.name == @name
      end
    end
  end
end
