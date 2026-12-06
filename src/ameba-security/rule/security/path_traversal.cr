require "./path_checks"
require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows building file paths from request data.
  #
  # A request value or an uploaded file name that reaches a file-system call
  # can point outside the intended folder when it holds `..` segments. The
  # rule reports calls where the path is not reduced to a base name and the
  # method has no check that the expanded path stays inside the base folder.
  # Calls that only test for existence or read metadata are reported with
  # medium confidence, every other call with high confidence.
  #
  # For example, this is considered invalid:
  #
  # ```
  # File.read(File.join("public", env.params.url["name"]))
  # File.write("uploads/#{part.filename}", data)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # File.read(File.join("public", File.basename(env.params.url["name"])))
  #
  # path = File.expand_path(name, root)
  # raise "invalid path" unless path.starts_with?(root + File::SEPARATOR)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/PathTraversal:
  #   Enabled: true
  #   MinConfidence: High
  #   ExtraSinks: []
  #   ExtraSources: []
  #   Sanitizers: []
  # ```
  #
  # Reference: [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
  class PathTraversal < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows building file paths from request data"
      extra_sinks [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
      sanitizers [] of String, as: Array(String)
    end

    MSG        = "Request data reaches a file path; use `File.basename` or check that the expanded path stays inside the base folder"
    MEDIUM_MSG = "Request data is joined into a path; make sure the result cannot leave the base folder"
    CHECK_MSG  = "Request data may reach a file existence or metadata check; use `File.basename` or check that the expanded path stays inside the base folder"

    FILE_SINKS = %w[
      File.read File.open File.new File.write File.delete File.delete? File.rename File.copy
      File.each_line File.read_lines File.touch File.chmod
      Dir.glob Dir.children Dir.entries Dir.mkdir Dir.mkdir_p Dir.delete Dir.each_child
      FileUtils.rm FileUtils.rm_r FileUtils.rm_rf FileUtils.cp FileUtils.cp_r FileUtils.mv
      FileUtils.mkdir_p FileUtils.touch
    ]
    CHECK_SINKS    = %w[File.info File.info? File.exists? File.file? File.size Dir.exists?]
    TWO_PATH_SINKS = %w[File.rename File.copy FileUtils.cp FileUtils.cp_r FileUtils.mv]
    SEND_FILE      = "send_file"
    JOIN_METHOD    = "join"
    DIVIDE_METHOD  = "/"

    PATH_BUILDERS     = Flow::CallPatternSet.new(%w[File.join Path.[] Path.new])
    PATH_CONSTRUCTORS = Flow::CallPatternSet.new(%w[Path.[] Path.new])
    FILE_SINK_SET     = Flow::CallPatternSet.new(FILE_SINKS)
    CHECK_SINK_SET    = Flow::CallPatternSet.new(CHECK_SINKS)
    TWO_PATH_SET      = Flow::CallPatternSet.new(TWO_PATH_SINKS)
    SEND_FILE_SET     = Flow::CallPatternSet.new([SEND_FILE])
    FORM_DATA_PARSE   = Flow::CallPattern.parse("FormData.parse")

    class UploadFilename < Flow::TaintSource
      FILENAME = "filename"

      def matches?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
        return false unless node.is_a?(Crystal::Call) && node.name == FILENAME

        obj = node.obj
        return false unless obj.is_a?(Crystal::Var)

        binding = frame.lookup(obj.name)
        return false unless binding && binding.kind.block_parameter?

        owner = binding.owner
        !owner.nil? && FORM_DATA_PARSE.matches?(owner)
      end
    end

    @[YAML::Field(ignore: true)]
    @extra_sink_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      arguments = path_arguments(node)
      return report_sink(source, node, arguments, frame) unless arguments.empty?

      report_builder(source, node, frame)
    end

    private def report_sink(source : Source, node : Crystal::Call, arguments : Array(Crystal::ASTNode), frame : Flow::Frame) : Nil
      return unless arguments.any? { |argument| tracer.origin(argument, frame) }
      return if PathChecks.contained?(frame)

      if CHECK_SINK_SET.matches?(node)
        report(source, node, CHECK_MSG, Confidence::Medium)
      else
        report(source, node, MSG, Confidence::High)
      end
    end

    private def report_builder(source : Source, node : Crystal::ASTNode, frame : Flow::Frame) : Nil
      return unless builder?(node)
      return if frame.enclosing.any? { |outer| builder?(outer) }
      return unless tracer.origin(node, frame)
      return if PathChecks.contained?(frame) || sink_in_scope?(frame)

      report(source, node, MEDIUM_MSG, Confidence::Medium)
    end

    private def sink_in_scope?(frame : Flow::Frame) : Bool
      PathChecks.contains?(PathChecks.scope(frame).node) do |node|
        node.is_a?(Crystal::Call) && !path_arguments(node).empty?
      end
    end

    private def path_arguments(call : Crystal::Call) : Array(Crystal::ASTNode)
      case
      when SEND_FILE_SET.matches?(call) then send_file_arguments(call)
      when TWO_PATH_SET.matches?(call)  then call.args.first(2)
      when FILE_SINK_SET.matches?(call) || CHECK_SINK_SET.matches?(call) || extra_sink_patterns.matches?(call)
        call.args.first(1)
      else Array(Crystal::ASTNode).new
      end
    end

    private def send_file_arguments(call : Crystal::Call) : Array(Crystal::ASTNode)
      call.args.size > 1 ? call.args[1, 1] : call.args
    end

    private def builder?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::Call) && call_builder?(node)
    end

    private def call_builder?(call : Crystal::Call) : Bool
      return true if PATH_BUILDERS.matches?(call)

      obj = call.obj
      return false unless obj && call.args.size == 1

      case call.name
      when JOIN_METHOD   then path_construction?(obj)
      when DIVIDE_METHOD then path_construction?(obj) || builder?(obj)
      else                    false
      end
    end

    private def path_construction?(node : Crystal::ASTNode) : Bool
      PATH_CONSTRUCTORS.matches?(node)
    end

    private def tracer : Flow::Tracer
      @tracer ||= PathChecks.tracer([request_source, UploadFilename.new] of Flow::TaintSource, sanitizers)
    end

    private def extra_sink_patterns : Flow::CallPatternSet
      @extra_sink_patterns ||= Flow::CallPatternSet.from_config(extra_sinks)
    end
  end
end
