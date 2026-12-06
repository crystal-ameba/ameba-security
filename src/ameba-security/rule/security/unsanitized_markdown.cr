require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows rendering Markdown to HTML without sanitising it.
  #
  # The renderer lets raw HTML and script links through by default, so
  # rendered user text can run script in the browser of the reader. Output
  # that is passed to a sanitizer, or that is rendered with `safe: true`, is
  # not reported. Sources that are literals, constants or files read at
  # build or start time are not reported either.
  #
  # Request data that reaches the renderer has high confidence. Any other
  # source has medium confidence, so it is reported only when `MinConfidence`
  # is lowered.
  #
  # For example, this is considered invalid:
  #
  # ```
  # html = Markd.to_html(params["body"])
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # html = POLICY.process(Markd.to_html(params["body"]))
  # html = Markd.to_html(params["body"], Markd::Options.new(safe: true))
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/UnsanitizedMarkdown:
  #   Enabled: true
  #   MinConfidence: High
  #   Renderers:
  #     - Markd.to_html
  #   Sanitizers:
  #     - sanitize
  #     - sanitize_html
  #     - process
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
  class UnsanitizedMarkdown < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows rendering Markdown to HTML without sanitising it"
      renderers %w[Markd.to_html], as: Array(String)
      sanitizers %w[sanitize sanitize_html process], as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    MSG        = "Markdown from request data is rendered without sanitising; pass the HTML through a sanitizer"
    MSG_SOURCE = "Rendered Markdown may hold raw HTML; pass it through a sanitizer or render with `safe: true`"

    OPTIONS_CONSTRUCTOR = Flow::CallPattern.parse("Markd::Options.new")
    FILE_READS          = Flow::CallPatternSet.new(%w[File.read File.open ARGF.read ARGF.gets_to_end read_file])
    SAFE_ARGUMENT       = "safe"
    SAFE_SETTER         = "safe="
    OPTIONS_ARGUMENT    = "options"
    MAX_DEPTH           = 8

    @[YAML::Field(ignore: true)]
    @renderer_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @sanitizer_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    protected def examine(source : Source) : Nil
      constants = Flow::ConstantTable.of(source.ast)
      Flow::Visitor.new(source.ast) do |node, frame|
        check(source, node, frame, constants) if node.is_a?(Crystal::Call)
      end
    end

    private def check(source : Source, call : Crystal::Call, frame : Flow::Frame, constants : Flow::ConstantTable) : Nil
      return unless renderer_patterns.matches?(call)
      return unless markdown = call.args.first?
      return if safe_options?(options_argument(call), frame, constants, 0)
      return if trusted_source?(markdown, frame, 0)
      return if sanitized?(call, frame)

      if tracer.origin(markdown, frame)
        report(source, call, MSG, Confidence::High)
      else
        report(source, call, MSG_SOURCE, Confidence::Medium)
      end
    end

    private def options_argument(call : Crystal::Call) : Crystal::ASTNode?
      call.args[1]? || call.named_args.try(&.find { |argument| argument.name == OPTIONS_ARGUMENT }).try(&.value)
    end

    private def safe_options?(node : Crystal::ASTNode?, frame : Flow::Frame, constants : Flow::ConstantTable, depth : Int32) : Bool
      return false if node.nil? || depth > MAX_DEPTH

      case resolved = constants.resolve(node)
      when Crystal::Call then safe_constructor?(resolved)
      when Crystal::Var  then safe_variable?(resolved, frame, constants, depth)
      else
        false
      end
    end

    private def safe_variable?(variable : Crystal::Var, frame : Flow::Frame, constants : Flow::ConstantTable, depth : Int32) : Bool
      return true if frame.root.calls?(SAFE_SETTER)

      assignments = frame.lookup(variable.name).try(&.assignments) || Array(Flow::Assignment).new
      !assignments.empty? && assignments.all? do |assignment|
        safe_options?(assignment.value, assignment.frame, constants, depth + 1)
      end
    end

    private def safe_constructor?(call : Crystal::Call) : Bool
      OPTIONS_CONSTRUCTOR.matches?(call) && safe_argument?(call)
    end

    private def safe_argument?(call : Crystal::Call) : Bool
      value = call.named_args.try(&.find { |named| named.name == SAFE_ARGUMENT }).try(&.value)
      value.is_a?(Crystal::BoolLiteral) && value.value
    end

    private def trusted_source?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH

      case node
      when Crystal::MacroExpression then true
      when Crystal::Call            then trusted_call?(node, frame, depth)
      when Crystal::Var             then trusted_variable?(node, frame, depth)
      else
        Flow.constant?(node, frame)
      end
    end

    private def trusted_call?(call : Crystal::Call, frame : Flow::Frame, depth : Int32) : Bool
      return true if FILE_READS.matches?(call)
      return false unless receiver = call.obj

      trusted_source?(receiver, frame, depth + 1) && call.args.all? { |argument| Flow.constant?(argument, frame) }
    end

    private def trusted_variable?(variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : Bool
      assignments = frame.lookup(variable.name).try(&.assignments) || Array(Flow::Assignment).new
      !assignments.empty? && assignments.all? do |assignment|
        trusted_source?(assignment.value, assignment.frame, depth + 1)
      end
    end

    private def sanitized?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return true if frame.ancestors.any? { |node| node.is_a?(Crystal::Call) && sanitizer_patterns.matches?(node) }

      assignment = frame.enclosing.last?
      return false unless assignment.is_a?(Crystal::Assign)

      target = assignment.target
      return false unless target.is_a?(Crystal::Var)

      found = false
      frame.root.node.accept(SanitizerFinder.new(target.name, sanitizer_patterns) { found = true })
      found
    end

    private def renderer_patterns : Flow::CallPatternSet
      @renderer_patterns ||= Flow::CallPatternSet.from_config(renderers)
    end

    private def sanitizer_patterns : Flow::CallPatternSet
      @sanitizer_patterns ||= Flow::CallPatternSet.from_config(sanitizers)
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource)
    end

    private class SanitizerFinder < Crystal::Visitor
      def initialize(@name : String, @sanitizers : Flow::CallPatternSet, &@found : ->)
      end

      def visit(node : Crystal::Call)
        @found.call if @sanitizers.matches?(node) && receives?(node)
        true
      end

      def visit(node : Crystal::ASTNode)
        true
      end

      private def receives?(call : Crystal::Call) : Bool
        [call.obj].concat(call.args).any? { |node| node.is_a?(Crystal::Var) && node.name == @name }
      end
    end
  end
end
