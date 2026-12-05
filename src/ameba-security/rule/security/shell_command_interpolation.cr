module Ameba::Rule::Security
  # A rule that disallows interpolating values into shell commands.
  #
  # A command string runs through a shell when it is passed to backticks,
  # `system`, `Process.run` with `shell: true` or `sh -c`. Interpolated
  # values can then inject extra commands.
  #
  # A command with a value that comes from request data has high
  # confidence. A command with any other interpolated value has medium
  # confidence, and one that only reads `ENV` has low confidence, so
  # `MinConfidence: Medium` reports every interpolated command.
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
  #   Sanitizers: []
  # ```
  class ShellCommandInterpolation < Base
    properties do
      since_version "0.1.0"
      description "Disallows interpolating values into shell commands"
      extra_sinks [] of String, as: Array(String)
      sanitizers [] of String, as: Array(String)
    end

    MSG         = "Shell command contains interpolated values; pass the arguments as an array or wrap values in `Process.quote`"
    REQUEST_MSG = "Shell command contains request data; pass the arguments as an array or wrap values in `Process.quote`"

    REQUEST_SOURCES = [Flow::RequestSource.new] of Flow::TaintSource

    SHELL_FUNCTIONS = Flow::CallPatternSet.new(%w[` system])
    PROCESS_CALLS   = Flow::CallPatternSet.new(%w[Process.run Process.new Process.exec])
    QUOTE_CALLS     = %w[Process.quote Process.quote_posix Process.quote_windows]
    SHELLS          = %w[sh bash zsh]
    SHELL_FLAG      = "-c"
    ENV_READERS     = %w[[] []? fetch]

    @[YAML::Field(ignore: true)]
    @extra_sink_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @sanitizer_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @request_tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      command = command_argument(node) || frame.helpers.dangerous_argument(node)
      return unless command

      command_strings(command, frame).each do |string, string_frame|
        unsafe = unsafe_pieces(string, string_frame)
        next if unsafe.empty?

        confidence = confidence_for(unsafe, string_frame)
        report(source, string, confidence.high? ? REQUEST_MSG : MSG, confidence)
      end
    end

    protected def helper_index(ast : Crystal::ASTNode) : Flow::HelperIndex
      Flow::HelperIndex.new(ast, sanitizer_patterns) { |call| command_argument(call) }
    end

    protected def command_argument(call : Crystal::Call) : Crystal::ASTNode?
      case
      when SHELL_FUNCTIONS.matches?(call)     then argument(call, 0, "command")
      when PROCESS_CALLS.matches?(call)       then process_command(call)
      when extra_sink_patterns.matches?(call) then call.args.first?
      end
    end

    private def process_command(call : Crystal::Call) : Crystal::ASTNode?
      return argument(call, 0, "command") if shell_enabled?(call)

      shell_script(call)
    end

    private def shell_enabled?(call : Crystal::Call) : Bool
      shell = call.named_args.try(&.find(&.name.== "shell"))
      value = shell.try(&.value)
      value.is_a?(Crystal::BoolLiteral) && value.value
    end

    private def shell_script(call : Crystal::Call) : Crystal::ASTNode?
      binary = argument(call, 0, "command")
      return unless binary.is_a?(Crystal::StringLiteral) && File.basename(binary.value).in?(SHELLS)

      args = argument(call, 1, "args")
      return unless args.is_a?(Crystal::ArrayLiteral) || args.is_a?(Crystal::TupleLiteral)

      flag = args.elements.index { |element| element.is_a?(Crystal::StringLiteral) && element.value == SHELL_FLAG }
      flag.try { |index| args.elements[index + 1]? }
    end

    private def argument(call : Crystal::Call, index : Int32, name : String) : Crystal::ASTNode?
      call.args[index]? || call.named_args.try(&.find(&.name.== name)).try(&.value)
    end

    private def command_strings(command : Crystal::ASTNode, frame : Flow::Frame) : Array({Crystal::ASTNode, Flow::Frame})
      return [{command, frame}] if composed?(command)
      return Array({Crystal::ASTNode, Flow::Frame}).new unless command.is_a?(Crystal::Var)

      assignments = frame.lookup(command.name).try(&.assignments) || Array(Flow::Assignment).new
      assignments.select { |assignment| composed?(assignment.value) }.map { |assignment| {assignment.value, assignment.frame} }
    end

    private def composed?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::StringInterpolation) || concatenation?(node)
    end

    private def concatenation?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::Call) && node.name == "+" && !node.obj.nil? && node.args.size == 1
    end

    private def unsafe_pieces(node : Crystal::ASTNode, frame : Flow::Frame) : Array(Crystal::ASTNode)
      pieces(node).reject { |piece| safe?(piece, frame) }
    end

    private def pieces(node : Crystal::ASTNode) : Array(Crystal::ASTNode)
      case
      when node.is_a?(Crystal::StringInterpolation)
        node.expressions.flat_map { |expression| pieces(expression) }
      when concatenation?(node)
        call = node.as(Crystal::Call)
        pieces(call.obj.as(Crystal::ASTNode)) + pieces(call.args.first)
      else
        [node]
      end
    end

    private def safe?(piece : Crystal::ASTNode, frame : Flow::Frame) : Bool
      Flow.constant?(piece, frame) || Flow::Tracer.neutral?(piece) || quoted?(piece)
    end

    private def quoted?(piece : Crystal::ASTNode) : Bool
      sanitizer_patterns.matches?(piece)
    end

    private def confidence_for(unsafe : Array(Crystal::ASTNode), frame : Flow::Frame) : Confidence
      return Confidence::High if unsafe.any? { |piece| request_tracer.origin(piece, frame) }

      unsafe.all? { |piece| env_read?(piece) } ? Confidence::Low : Confidence::Medium
    end

    private def env_read?(piece : Crystal::ASTNode) : Bool
      return false unless piece.is_a?(Crystal::Call) && piece.name.in?(ENV_READERS)

      obj = piece.obj
      obj.is_a?(Crystal::Path) && obj.names == ["ENV"]
    end

    private def extra_sink_patterns : Flow::CallPatternSet
      @extra_sink_patterns ||= Flow::CallPatternSet.from_config(extra_sinks)
    end

    private def request_tracer : Flow::Tracer
      @request_tracer ||= Flow::Tracer.new(REQUEST_SOURCES, sanitizer_patterns)
    end

    private def sanitizer_patterns : Flow::CallPatternSet
      @sanitizer_patterns ||= Flow::CallPatternSet.from_config(sanitizers, QUOTE_CALLS)
    end
  end
end
