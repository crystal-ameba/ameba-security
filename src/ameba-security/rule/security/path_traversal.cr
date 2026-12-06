require "./file_calls"
require "./path_checks"
require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows building file paths from request data.
  #
  # A request value or an uploaded file name that reaches a file-system call
  # can point outside the intended folder when it holds `..` segments. With
  # default settings the rule reports request data that is seen reaching a
  # call that reads, writes, deletes, moves or lists, when the path is not
  # reduced to a base name and the value is not checked before the call.
  # Calls that only test for existence or read metadata are reported with
  # medium confidence, a value that only passed through a method the rule
  # cannot see into is reported one level lower, and so is a value that is
  # checked before the call. The calls come from `File`, `Dir` and `FileUtils`,
  # and from `send_file` of Kemal (the path follows the context) and of Grip
  # (called on the context, the path comes first).
  #
  # `File.basename` only keeps the last segment: it can still return `..`, so
  # it is accepted for calls on a single file and not for calls on a folder or
  # a whole tree. Helper names such as `sanitize_filename` are a project
  # convention: list yours under `Sanitizers`.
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
  #
  # Docs: [File](https://crystal-lang.org/api/latest/File.html), [Dir](https://crystal-lang.org/api/latest/Dir.html), [FileUtils](https://crystal-lang.org/api/latest/FileUtils.html), [Kemal](https://github.com/kemalcr/kemal)
  class PathTraversal < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows building file paths from request data"
      extra_sinks [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
      sanitizers [] of String, as: Array(String)
    end

    MSG               = "Request data reaches a file path; use `File.basename` or check that the expanded path stays inside the base folder"
    MAY_MSG           = "Request data may reach a file path; use `File.basename` or check that the expanded path stays inside the base folder"
    DIRECTORY_MSG     = "Request data reaches a folder or tree call; check that the expanded path stays inside the base folder, a base name can still be `..`"
    DIRECTORY_MAY_MSG = "Request data may reach a folder or tree call; check that the expanded path stays inside the base folder, a base name can still be `..`"
    MEDIUM_MSG        = "Request data is joined into a path; make sure the result cannot leave the base folder"
    CHECK_MSG         = "Request data may reach a file existence or metadata check; use `File.basename` or check that the expanded path stays inside the base folder"
    SEND_FILE         = "send_file"
    JOIN_METHOD       = "join"
    DIVIDE_METHOD     = "/"
    PATH_BUILDERS     = Flow::CallPatternSet.new(%w[File.join Path.[] Path.new])
    PATH_CONSTRUCTORS = Flow::CallPatternSet.new(%w[Path.[] Path.new])
    SEND_FILE_SET     = Flow::CallPatternSet.new([SEND_FILE])
    CHECK_LEVEL       = Confidence::Medium
    DEFAULT_LEVEL     = Confidence::High

    private record Target, arguments : Array(Crystal::ASTNode), level : Confidence, kind : FileCalls::Kind?, on_directory : Bool

    private record Finding, confidence : Confidence, direct : Bool

    @[YAML::Field(ignore: true)]
    @extra_sink_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    @[YAML::Field(ignore: true)]
    @strict_tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      target = target_of(node, frame)
      return report_builder(source, node, frame) unless target

      report_sink(source, node, target, frame)
    end

    private def report_sink(source : Source, node : Crystal::Call, target : Target, frame : Flow::Frame) : Nil
      tracer = tracer_for(target)
      findings = target.arguments.compact_map { |argument| finding(tracer, argument, target.level, node, frame) }
      found = findings.max_by?(&.confidence)
      return unless found

      report(source, node, message(target, found), found.confidence)
    end

    private def report_builder(source : Source, node : Crystal::Call, frame : Flow::Frame) : Nil
      return unless builder?(node, frame)
      return if frame.enclosing.any? { |outer| builder?(outer, frame) }
      return if sink_in_scope?(frame)

      found = finding(tracer, node, Confidence::Medium, nil, frame)
      return unless found

      report(source, node, MEDIUM_MSG, found.confidence)
    end

    private def finding(tracer : Flow::Tracer, argument : Crystal::ASTNode, level : Confidence, call : Crystal::Call?, frame : Flow::Frame) : Finding?
      reach = tracer.reach(argument, frame)
      return unless reach

      seen = reach.direct ? level : level.lower
      return unless seen

      case PathChecks.guard(tracer, argument, call, frame)
      in .rooted?  then nil
      in .checked? then seen.lower.try { |lowered| Finding.new(lowered, reach.direct) }
      in .none?    then Finding.new(seen, reach.direct)
      end
    end

    private def message(target : Target, found : Finding) : String
      return CHECK_MSG if target.kind.try(&.test?)

      seen = found.direct && found.confidence.high?
      return seen ? DIRECTORY_MSG : DIRECTORY_MAY_MSG if target.on_directory

      seen ? MSG : MAY_MSG
    end

    private def sink_in_scope?(frame : Flow::Frame) : Bool
      PathChecks.contains?(frame.unit.node) do |node|
        node.is_a?(Crystal::Call) && !target_of(node, frame).nil?
      end
    end

    private def target_of(call : Crystal::Call, frame : Flow::Frame) : Target?
      if entry = FileCalls.lookup(call, frame)
        paths = entry.paths(call)
        return if paths.empty?

        return Target.new(paths, entry.kind.test? ? CHECK_LEVEL : DEFAULT_LEVEL, entry.kind, entry.on_directory?)
      end

      arguments = other_arguments(call, frame)
      Target.new(arguments, DEFAULT_LEVEL, nil, false) unless arguments.empty?
    end

    private def other_arguments(call : Crystal::Call, frame : Flow::Frame) : Array(Crystal::ASTNode)
      case
      when SEND_FILE_SET.matches?(call, frame)       then send_file_arguments(call)
      when context_send_file?(call, frame)           then call.args.first(1)
      when extra_sink_patterns.matches?(call, frame) then call.args.first(1)
      else                                                Array(Crystal::ASTNode).new
      end
    end

    private def send_file_arguments(call : Crystal::Call) : Array(Crystal::ASTNode)
      call.args.size > 1 ? call.args[1, 1] : call.args
    end

    private def context_send_file?(call : Crystal::Call, frame : Flow::Frame) : Bool
      receiver = call.obj
      call.name == SEND_FILE && !receiver.nil? && Flow::Roots.context?(receiver, frame)
    end

    private def builder?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      node.is_a?(Crystal::Call) && call_builder?(node, frame)
    end

    private def call_builder?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return true if PATH_BUILDERS.matches?(call, frame)

      obj = call.obj
      return false unless obj && call.args.size == 1

      case call.name
      when JOIN_METHOD   then PATH_CONSTRUCTORS.matches?(obj, frame)
      when DIVIDE_METHOD then PATH_CONSTRUCTORS.matches?(obj, frame) || builder?(obj, frame)
      else                    false
      end
    end

    private def tracer_for(target : Target) : Flow::Tracer
      target.on_directory ? strict_tracer : tracer
    end

    private def tracer : Flow::Tracer
      @tracer ||= PathChecks.tracer([request_source] of Flow::TaintSource, sanitizers)
    end

    private def strict_tracer : Flow::Tracer
      @strict_tracer ||= PathChecks.tracer([request_source] of Flow::TaintSource, sanitizers, base_names: false)
    end

    private def extra_sink_patterns : Flow::CallPatternSet
      @extra_sink_patterns ||= Flow::CallPatternSet.from_config(extra_sinks)
    end
  end
end
