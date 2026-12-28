require "../../support/request_data"

module Ameba::Rule::Security
  # A rule that disallows interpolating values into shell commands.
  #
  # A command string runs through a shell when it is passed to backticks,
  # `system`, `Process.run` (also `new` and `exec`) with `shell: true`, or
  # when a shell is started with a script option (`sh -c`, `bash -lc`) by
  # `Process.run`, `run?`, `new`, `exec`, `capture`, `capture?`,
  # `capture_result` or `capture_result?`, with the arguments in an array
  # or listed one by one. Interpolated values can then inject extra commands.
  #
  # With default settings only commands that contain request data are
  # reported. A command with any other interpolated value has medium
  # confidence, and one that only reads `ENV` has low confidence, so
  # `MinConfidence: Medium` reports every interpolated command. Strings built
  # with `+`, `+=`, `%`, `sprintf` and `join` on an array literal are followed;
  # `String.build` and an args array held in a variable are not.
  #
  # `Shells` lists the program names that count as shells. A project can
  # change the list.
  #
  # For example, this is considered invalid:
  #
  # ```
  # system("git clone #{params["url"]}")
  # `ls #{request.query_params["dir"]}`
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # Process.run("git", ["clone", url])
  # system("git clone #{Process.quote(url)}")
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/ShellCommandInterpolation:
  #   Enabled: true
  #   MinConfidence: High
  #   ExtraSinks: []
  #   ExtraSources: []
  #   ExtraSanitizers: []
  #   Shells: [sh, bash, zsh, dash, ksh, ash, fish]
  # ```
  #
  # Reference: [CWE-78](https://cwe.mitre.org/data/definitions/78.html)
  class ShellCommandInterpolation < Base
    include Support::RequestData

    properties do
      since_version "0.1.0"
      description "Disallows interpolating values into shell commands"
      min_confidence :high, as: Confidence
      extra_sinks [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
      extra_sanitizers [] of String, as: Array(String)
      shells %w[sh bash zsh dash ksh ash fish], as: Array(String)
    end

    MSG         = "Shell command contains interpolated values; pass the arguments as an array or wrap values in `Process.quote`"
    MSG_REQUEST = "Shell command contains request data; pass the arguments as an array or wrap values in `Process.quote`"

    SHELL_FUNCTIONS = Flow::CallPatternSet.new(%w[` system])
    SHELL_PROCESSES = Flow::CallPatternSet.new(%w[Process.run Process.new Process.exec])
    PROCESS_CALLS   = Flow::CallPatternSet.new(%w[
      Process.run Process.run? Process.new Process.exec
      Process.capture Process.capture? Process.capture_result Process.capture_result?
    ])
    SCRIPT_OPTION   = /\A-[A-Za-z]*c\z/
    APPEND_OPERATOR = "+"
    ENV_READERS     = %w[[] []? fetch]
    SANITIZERS      = %w[Process.quote Process.quote_posix]

    @[YAML::Field(ignore: true)]
    private getter extra_sink_patterns : Flow::CallPatternSet { Flow::CallPatternSet.from_config(extra_sinks) }

    @[YAML::Field(ignore: true)]
    private getter sanitizer_patterns : Flow::CallPatternSet { Flow::CallPatternSet.from_config(SANITIZERS + extra_sanitizers) }

    @[YAML::Field(ignore: true)]
    private getter request_tracer : Flow::Tracer { Flow::Tracer.new(request_sources, sanitizer_patterns) }

    protected def examine(source : Source) : Nil
      helpers = helper_index(source)
      Flow::Visitor.new(source.ast) do |node, frame|
        check(source, node, frame, helpers) if node.is_a?(Crystal::Call)
      end
    end

    private def check(source : Source, node : Crystal::Call, frame : Flow::Frame, helpers : Flow::HelperIndex) : Nil
      command = command_argument(node, frame) || helpers.dangerous_argument(node)
      return unless command

      command_strings(command, frame).each do |string, string_frame|
        unsafe = unsafe_pieces(string, string_frame)
        next if unsafe.empty?

        confidence = confidence_for(unsafe, string_frame)
        report(source, string, confidence.high? ? MSG_REQUEST : MSG, confidence)
      end
    end

    protected def helper_index(source : Source) : Flow::HelperIndex
      Flow::HelperIndex.new(source.ast, sanitizer_patterns, relative_path(source).to_s) { |node, frame| commands(node, frame) }
    end

    private def commands(node : Crystal::ASTNode, frame : Flow::Frame) : Array(Crystal::ASTNode)
      return Array(Crystal::ASTNode).new unless node.is_a?(Crystal::Call)

      [command_argument(node, frame)].compact
    end

    protected def command_argument(call : Crystal::Call, frame : Flow::Frame) : Crystal::ASTNode?
      case
      when SHELL_FUNCTIONS.matches?(call, frame)     then argument(call, 0, "command")
      when PROCESS_CALLS.matches?(call, frame)       then process_command(call, frame)
      when extra_sink_patterns.matches?(call, frame) then call.args.first?
      end
    end

    private def process_command(call : Crystal::Call, frame : Flow::Frame) : Crystal::ASTNode?
      return argument(call, 0, "command") if SHELL_PROCESSES.matches?(call, frame) && shell_enabled?(call)

      shell_script(call)
    end

    private def shell_enabled?(call : Crystal::Call) : Bool
      shell = call.named_args.try(&.find(&.name.== "shell"))
      value = shell.try(&.value)
      value.is_a?(Crystal::BoolLiteral) && value.value
    end

    private def shell_script(call : Crystal::Call) : Crystal::ASTNode?
      words = command_words(call)
      shell = words.first?
      return unless shell.is_a?(Crystal::StringLiteral) && shell.value.rpartition('/').last.in?(shells)

      option = words.index { |word| word.is_a?(Crystal::StringLiteral) && word.value.scrub.matches?(SCRIPT_OPTION) }
      option.try { |index| words[index + 1]? }
    end

    private def command_words(call : Crystal::Call) : Array(Crystal::ASTNode)
      command = argument(call, 0, "command")
      return Array(Crystal::ASTNode).new unless command
      return literal_elements(command) if literal_list?(command)

      list = argument(call, 1, "args")
      return [command] + literal_elements(list) if list && literal_list?(list)

      call.args.size > 1 ? call.args : [command]
    end

    private def literal_list?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::ArrayLiteral) || node.is_a?(Crystal::TupleLiteral)
    end

    private def literal_elements(node : Crystal::ASTNode) : Array(Crystal::ASTNode)
      case node
      when Crystal::ArrayLiteral, Crystal::TupleLiteral then node.elements
      else                                                   Array(Crystal::ASTNode).new
      end
    end

    private def argument(call : Crystal::Call, index : Int32, name : String) : Crystal::ASTNode?
      call.args[index]? || call.named_args.try(&.find(&.name.== name)).try(&.value)
    end

    private def command_strings(command : Crystal::ASTNode, frame : Flow::Frame) : Array({Crystal::ASTNode, Flow::Frame})
      return [{command, frame}] if Flow.composed?(command)
      return Array({Crystal::ASTNode, Flow::Frame}).new unless command.is_a?(Crystal::Var)

      binding = frame.lookup(command.name)
      return Array({Crystal::ASTNode, Flow::Frame}).new unless binding

      appended = AppendedValues.of(binding.frame.node, command.name)
      assignments = binding.assignments.select { |assignment| Flow.composed?(assignment.value) || appended.includes?(assignment.value.object_id) }
      assignments.map { |assignment| {assignment.value, assignment.frame} }
    end

    private class AppendedValues < Crystal::Visitor
      getter ids = Set(UInt64).new

      def initialize(@name : String)
      end

      def self.of(scope : Crystal::ASTNode, name : String) : Set(UInt64)
        collector = new(name)
        scope.accept(collector)
        collector.ids
      end

      def visit(node : Crystal::OpAssign)
        target = node.target
        @ids << node.value.object_id if node.op == APPEND_OPERATOR && target.is_a?(Crystal::Var) && target.name == @name
        true
      end

      def visit(node : Crystal::ASTNode)
        true
      end
    end

    private def unsafe_pieces(node : Crystal::ASTNode, frame : Flow::Frame) : Array(Crystal::ASTNode)
      Flow.pieces(node).reject { |piece| safe?(piece, frame) }
    end

    private def safe?(piece : Crystal::ASTNode, frame : Flow::Frame) : Bool
      Flow.constant?(piece, frame) || Flow::Tracer.neutral?(piece) || quoted?(piece, frame)
    end

    private def quoted?(piece : Crystal::ASTNode, frame : Flow::Frame) : Bool
      sanitizer_patterns.matches?(piece, frame)
    end

    private def confidence_for(unsafe : Array(Crystal::ASTNode), frame : Flow::Frame) : Confidence
      return Confidence::High if unsafe.any? { |piece| request_tracer.origin(piece, frame) }

      unsafe.all? { |piece| env_read?(piece, frame) } ? Confidence::Low : Confidence::Medium
    end

    private def env_read?(piece : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless piece.is_a?(Crystal::Call) && piece.name.in?(ENV_READERS)

      Flow.constant_named?(piece.obj, "ENV", frame)
    end
  end
end
