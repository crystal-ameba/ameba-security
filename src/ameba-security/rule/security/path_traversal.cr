require "../../support/file_calls"
require "../../support/path_checks"
require "../../support/request_data"

module Ameba::Rule::Security
  # A rule that disallows building file paths from request data.
  #
  # A request value or an uploaded file name that reaches a file-system call
  # can point outside the intended folder when it holds `..` segments.
  #
  # - High: request data reaches a call that reads, writes, deletes, moves or
  #   lists.
  # - Medium: request data reaches a call that only tests for existence or
  #   reads metadata.
  #
  # A value that went through a method the rule cannot see into, that is
  # checked before the call, or that follows other text in the same path
  # component is reported one level lower. `File.basename` can still return
  # `..`, so it is accepted only for a call on a single file. Add project
  # helpers such as `sanitize_filename` to `ExtraSanitizers`.
  #
  # `path.starts_with?(root)` is not a check when `root` has no trailing
  # separator: `/srv/data-old` starts with `/srv/data`. Such a check on an
  # expanded path is reported itself, with or without request data, and at
  # medium when another condition is combined with it.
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
  # root = File.expand_path("public").rchop('/')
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
  #   ExtraSanitizers: []
  # ```
  #
  # Reference: [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
  class PathTraversal < Base
    include Support::RequestData

    properties do
      since_version "0.1.0"
      description "Disallows building file paths from request data"
      min_confidence :high, as: Confidence
      extra_sinks [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
      extra_sanitizers [] of String, as: Array(String)
    end

    MSG               = "Request data reaches a file path; use `File.basename` or check that the expanded path stays inside the base folder"
    MSG_MAY           = "Request data may reach a file path; use `File.basename` or check that the expanded path stays inside the base folder"
    MSG_DIRECTORY     = "Request data reaches a folder or tree call; check that the expanded path stays inside the base folder, a base name can still be `..`"
    MSG_DIRECTORY_MAY = "Request data may reach a folder or tree call; check that the expanded path stays inside the base folder, a base name can still be `..`"
    MSG_MEDIUM        = "Request data is joined into a path; make sure the result cannot leave the base folder"
    MSG_OPEN_ROOT     = "This path check also accepts a sibling folder that starts with the same name; compare with the base folder plus a separator"
    MSG_CHECK         = "Request data may reach a file existence or metadata check; use `File.basename` or check that the expanded path stays inside the base folder"
    SEND_FILE         = "send_file"
    JOIN_METHOD       = "join"
    DIVIDE_METHOD     = "/"
    SEND_FILE_SET     = Flow::CallPatternSet.new([SEND_FILE])
    CHECK_LEVEL       = Confidence::Medium
    DEFAULT_LEVEL     = Confidence::High

    private record Target, arguments : Array(Crystal::ASTNode), level : Confidence, kind : Support::FileCalls::Kind?, on_directory : Bool

    private record Finding, confidence : Confidence, direct : Bool

    @[YAML::Field(ignore: true)]
    private getter extra_sink_patterns : Flow::CallPatternSet { Flow::CallPatternSet.from_config(extra_sinks) }

    @[YAML::Field(ignore: true)]
    private getter tracer : Flow::Tracer { Support::PathChecks.tracer(request_sources, extra_sanitizers) }

    @[YAML::Field(ignore: true)]
    private getter strict_tracer : Flow::Tracer { Support::PathChecks.tracer(request_sources, extra_sanitizers, base_names: false) }

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      target = target_of(node, frame)
      return report_sink(source, node, target, frame) if target
      return report_open_check(source, node, frame) if Support::PathChecks.open_check?(node, frame)

      report_builder(source, node, frame)
    end

    private def report_sink(source : Source, node : Crystal::Call, target : Target, frame : Flow::Frame) : Nil
      tracer = tracer_for(target)
      findings = target.arguments.compact_map { |argument| finding(tracer, argument, target.level, node, frame) }
      found = findings.max_by?(&.confidence)
      return unless found

      report(source, node, message(target, found), found.confidence)
    end

    private def report_open_check(source : Source, node : Crystal::Call, frame : Flow::Frame) : Nil
      report(source, node, MSG_OPEN_ROOT, combined?(frame) ? Confidence::Medium : Confidence::High)
    end

    # Another condition of the same test can reject the sibling folder.
    private def combined?(frame : Flow::Frame) : Bool
      frame.enclosing.reverse_each do |outer|
        case outer
        when Crystal::And, Crystal::Or          then return true
        when Crystal::Not, Crystal::Expressions then next
        else                                         return false
        end
      end
      false
    end

    private def report_builder(source : Source, node : Crystal::Call, frame : Flow::Frame) : Nil
      return unless builder?(node, frame)
      return if frame.enclosing.any? { |outer| builder?(outer, frame) }
      return if sink_in_scope?(frame)

      found = finding(tracer, node, Confidence::Medium, nil, frame)
      return unless found

      report(source, node, MSG_MEDIUM, found.confidence)
    end

    private def finding(tracer : Flow::Tracer, argument : Crystal::ASTNode, level : Confidence, call : Crystal::Call?, frame : Flow::Frame) : Finding?
      reach = tracer.reach(argument, frame)
      return unless reach

      seen = reach.direct ? level : level.lower
      seen = seen.try(&.lower) if Support::PathChecks.prefixed?(tracer, argument, frame)
      return unless seen

      case Support::PathChecks.guard(tracer, argument, call, frame)
      in .rooted?  then nil
      in .checked? then seen.lower.try { |lowered| Finding.new(lowered, reach.direct) }
      in .none?    then Finding.new(seen, reach.direct)
      end
    end

    private def message(target : Target, found : Finding) : String
      return MSG_CHECK if target.kind.try(&.test?)

      seen = found.direct && found.confidence.high?
      return seen ? MSG_DIRECTORY : MSG_DIRECTORY_MAY if target.on_directory

      seen ? MSG : MSG_MAY
    end

    private def sink_in_scope?(frame : Flow::Frame) : Bool
      Flow::NodeFinder.found_in?(frame.unit.node) do |node|
        node.is_a?(Crystal::Call) && !target_of(node, frame).nil?
      end
    end

    private def target_of(call : Crystal::Call, frame : Flow::Frame) : Target?
      if entry = Support::FileCalls.lookup(call, frame)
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
      return true if Support::PathChecks::BUILDERS.matches?(call, frame)

      obj = call.obj
      return false unless obj && call.args.size == 1

      case call.name
      when JOIN_METHOD   then Support::PathChecks::CONSTRUCTORS.matches?(obj, frame)
      when DIVIDE_METHOD then Support::PathChecks::CONSTRUCTORS.matches?(obj, frame) || builder?(obj, frame)
      else                    false
      end
    end

    private def tracer_for(target : Target) : Flow::Tracer
      target.on_directory ? strict_tracer : tracer
    end
  end
end
