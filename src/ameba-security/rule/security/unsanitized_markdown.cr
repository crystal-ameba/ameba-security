require "./html_safety"

module Ameba::Rule::Security
  # A rule that disallows rendering Markdown to HTML without sanitising it.
  #
  # The renderer lets raw HTML through by default, so rendered user text can
  # run script in the browser of the reader. With `Markd::Options.new(safe: true)`
  # it replaces raw HTML with a comment and drops links and images whose address
  # starts with an unsafe protocol (`javascript:`, `vbscript:`, `file:`, `data:`
  # except some image types). Output that is passed to a sanitizer, to
  # `HTML.escape`, or that is rendered with `safe: true` is not reported. Options
  # held in a constant or a local variable are followed, and so is `safe = true`
  # set on them; positional arguments of the options are not read. A policy of the Sanitize
  # library counts as a sanitizer when it is written as a chain that starts in the
  # `Sanitize` namespace, or is held by a local, constant or instance variable
  # assigned from such a chain; the names in `Sanitizers` are project helpers.
  # Output passed to `process` of any other value, such as a policy defined in
  # another file, is reported one level lower: name the call in `Sanitizers`
  # (`POLICY.process`) when it is a sanitizer.
  #
  # With default settings the rule reports request data that reaches the renderer.
  # Request data that went through a method the rule cannot see into is medium,
  # any other source is medium, and Markdown read with `File.read` is low. Sources
  # that are literals, constants or macro expressions are not reported. The
  # `Markd::Parser` and `Markd::HTMLRenderer` pair is not covered.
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
  # with `POLICY = Sanitize::Policy::HTMLSanitizer.common`.
  #
  # YAML configuration example:
  #
  # ```
  # Security/UnsanitizedMarkdown:
  #   Enabled: true
  #   MinConfidence: High
  #   Renderers:
  #     - Markd.to_html
  #   Sanitizers: []
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
  #
  # Docs: [Markd](https://github.com/icyleaf/markd), [Sanitize](https://github.com/straight-shoota/sanitize), [HTML](https://crystal-lang.org/api/latest/HTML.html)
  class UnsanitizedMarkdown < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows rendering Markdown to HTML without sanitising it"
      renderers %w[Markd.to_html], as: Array(String)
      sanitizers [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    MSG           = "Markdown from request data is rendered without sanitising; pass the HTML through a sanitizer"
    MSG_MAY       = "Markdown may come from request data and is rendered without sanitising; pass the HTML through a sanitizer"
    MSG_SOURCE    = "Rendered Markdown may hold raw HTML; pass it through a sanitizer or render with `safe: true`"
    MSG_FILE      = "Markdown read from a file may hold raw HTML; pass it through a sanitizer or render with `safe: true`"
    MSG_PROCESSED = "Rendered Markdown goes through `process` of a value that is not known to be a sanitizer; name the call in `Sanitizers` if it is one"

    OPTIONS_CONSTRUCTOR = Flow::CallPattern.parse("Markd::Options.new")
    FILE_READS          = Flow::CallPatternSet.new(%w[File.read ARGF.gets_to_end])
    BUILTIN_SANITIZERS  = %w[HTML.escape]
    SAFE_ARGUMENT       = "safe"
    SAFE_SETTER         = "safe="
    OPTIONS_ARGUMENT    = "options"
    MAX_DEPTH           = 8

    private enum SourceKind
      Trusted
      LocalFile
      Unknown
    end

    @[YAML::Field(ignore: true)]
    @renderer_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @sanitizer_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    protected def examine(source : Source) : Nil
      policies = policy_instance_names(source)
      Flow::Visitor.new(source.ast) do |node, frame|
        check(source, node, frame, policies) if node.is_a?(Crystal::Call)
      end
    end

    private def policy_instance_names(source : Source) : Set(String)
      names = Set(String).new
      Flow::Visitor.new(source.ast) do |node, frame|
        next unless node.is_a?(Crystal::Assign)

        target = node.target
        names << target.name if target.is_a?(Crystal::InstanceVar) && SanitizePolicy.policy?(node.value, frame)
      end
      names
    end

    private def check(source : Source, call : Crystal::Call, frame : Flow::Frame, policies : Set(String)) : Nil
      return unless renderer_patterns.matches?(call, frame)
      return unless markdown = call.args.first?
      return if safe_options?(options_argument(call), frame, 0)
      return if sanitized?(frame, policies)
      return unless finding = finding_for(markdown, frame)

      confidence, message = finding
      confidence, message = confidence.lower, MSG_PROCESSED if processed?(frame)
      report(source, call, message, confidence) if confidence
    end

    private def finding_for(markdown : Crystal::ASTNode, frame : Flow::Frame) : {Confidence, String}?
      if reach = tracer.reach(markdown, frame)
        return reach.direct ? {Confidence::High, MSG} : {Confidence::Medium, MSG_MAY}
      end

      case source_kind(markdown, frame, 0)
      in .trusted?    then nil
      in .local_file? then {Confidence::Low, MSG_FILE}
      in .unknown?    then {Confidence::Medium, MSG_SOURCE}
      end
    end

    private def options_argument(call : Crystal::Call) : Crystal::ASTNode?
      call.args[1]? || call.named_args.try(&.find { |argument| argument.name == OPTIONS_ARGUMENT }).try(&.value)
    end

    private def safe_options?(node : Crystal::ASTNode?, frame : Flow::Frame, depth : Int32) : Bool
      return false if node.nil? || depth > MAX_DEPTH

      case resolved = frame.constants.resolve(node)
      when Crystal::Call then safe_constructor?(resolved, frame)
      when Crystal::Var  then safe_variable?(resolved, frame, depth)
      else
        false
      end
    end

    private def safe_variable?(variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : Bool
      return true if calls_with(variable.name, frame).any? { |call| safe_setter?(call, frame) }

      assignments = frame.lookup(variable.name).try(&.assignments) || Array(Flow::Assignment).new
      !assignments.empty? && assignments.all? do |assignment|
        safe_options?(assignment.value, assignment.frame, depth + 1)
      end
    end

    private def safe_constructor?(call : Crystal::Call, frame : Flow::Frame) : Bool
      OPTIONS_CONSTRUCTOR.matches?(call, frame) && safe_argument?(call, frame)
    end

    private def safe_argument?(call : Crystal::Call, frame : Flow::Frame) : Bool
      enabled?(call.named_args.try(&.find { |named| named.name == SAFE_ARGUMENT }).try(&.value), frame)
    end

    private def safe_setter?(call : Crystal::Call, frame : Flow::Frame) : Bool
      call.name == SAFE_SETTER && enabled?(call.args.first?, frame)
    end

    private def enabled?(value : Crystal::ASTNode?, frame : Flow::Frame) : Bool
      return false unless value

      resolved = frame.constants.resolve(value)
      resolved.is_a?(Crystal::BoolLiteral) && resolved.value
    end

    private def source_kind(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : SourceKind
      return SourceKind::Unknown if depth > MAX_DEPTH

      case node
      when Crystal::MacroExpression then SourceKind::Trusted
      when Crystal::Call            then call_kind(node, frame, depth)
      when Crystal::Var             then variable_kind(node, frame, depth)
      else
        Flow.constant?(node, frame) ? SourceKind::Trusted : SourceKind::Unknown
      end
    end

    private def call_kind(call : Crystal::Call, frame : Flow::Frame, depth : Int32) : SourceKind
      return SourceKind::LocalFile if FILE_READS.matches?(call, frame)
      return SourceKind::Unknown unless receiver = call.obj
      return SourceKind::Unknown unless call.args.all? { |argument| Flow.constant?(argument, frame) }
      return SourceKind::Unknown if receiver.is_a?(Crystal::Path) && !held_value?(receiver, frame)

      source_kind(receiver, frame, depth + 1)
    end

    private def held_value?(path : Crystal::Path, frame : Flow::Frame) : Bool
      !frame.constants.resolve(path).same?(path)
    end

    private def variable_kind(variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : SourceKind
      assignments = frame.lookup(variable.name).try(&.assignments) || Array(Flow::Assignment).new
      return SourceKind::Unknown if assignments.empty?

      assignments.max_of { |assignment| source_kind(assignment.value, assignment.frame, depth + 1) }
    end

    private def sanitized?(frame : Flow::Frame, policies : Set(String)) : Bool
      passed_to?(frame) { |node| sanitizing?(node, frame, policies) }
    end

    private def processed?(frame : Flow::Frame) : Bool
      passed_to?(frame) { |node| node.is_a?(Crystal::Call) && node.name == SanitizePolicy::PROCESS_METHOD }
    end

    private def passed_to?(frame : Flow::Frame, & : Crystal::ASTNode -> Bool) : Bool
      return true if frame.ancestors.any? { |node| yield node }

      assignment = frame.enclosing.last?
      return false unless assignment.is_a?(Crystal::Assign)

      target = assignment.target
      return false unless target.is_a?(Crystal::Var)

      calls_with(target.name, frame).any? { |node| yield node }
    end

    private def calls_with(name : String, frame : Flow::Frame) : Array(Crystal::Call)
      finder = VariableCalls.new(name)
      frame.unit.node.accept(finder)
      finder.calls
    end

    private def sanitizing?(node : Crystal::ASTNode, frame : Flow::Frame, policies : Set(String)) : Bool
      sanitizer_patterns.matches?(node, frame) || SanitizePolicy.output?(node, frame, policies)
    end

    private def renderer_patterns : Flow::CallPatternSet
      @renderer_patterns ||= Flow::CallPatternSet.from_config(renderers)
    end

    private def sanitizer_patterns : Flow::CallPatternSet
      @sanitizer_patterns ||= Flow::CallPatternSet.from_config(sanitizers, BUILTIN_SANITIZERS)
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource)
    end

    private class VariableCalls < Crystal::Visitor
      getter calls = Array(Crystal::Call).new

      def initialize(@name : String)
      end

      def visit(node : Crystal::Call)
        calls << node if receives?(node)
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
