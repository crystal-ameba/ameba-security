require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows building a regular expression from an unescaped value.
  #
  # A value with pattern characters changes what the expression matches. A
  # piece is accepted when it is a constant, a number, wrapped in
  # `Regex.escape`, built with `Regex.union` or the `source` of another regex
  # (on any receiver: the rule does not check where that regex came from).
  #
  # A value that comes from request data has medium confidence, request data
  # that went through a method the rule cannot see into has low confidence,
  # and any other unsafe value has low confidence. This rule reports nothing by
  # default: set `MinConfidence: Low` to see the reports.
  #
  # For example, this is considered invalid:
  #
  # ```
  # Regex.new(params["q"])
  # name.matches?(/^#{prefix}$/)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # Regex.new(Regex.escape(params["q"]))
  # name.matches?(/^#{Regex.escape(prefix)}$/)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/RegexInterpolation:
  #   Enabled: true
  #   MinConfidence: Low
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html)
  #
  # Docs: [Regex](https://crystal-lang.org/api/latest/Regex.html)
  class RegexInterpolation < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows building a regular expression from an unescaped value"
      extra_sources [] of String, as: Array(String)
    end

    REQUEST_MSG = "Request data is used as a regular expression; wrap it in `Regex.escape` or limit what the pattern can be"
    MAYBE_MSG   = "Request data may be used as a regular expression; wrap it in `Regex.escape` or limit what the pattern can be"
    MSG         = "Value is interpolated into a regular expression; wrap it in `Regex.escape` if it is meant as plain text"

    REGEX_CLASS     = "Regex"
    SOURCE_ARGUMENT = "source"
    SAFE_CALLS      = Flow::CallPatternSet.new(%w[Regex.escape Regex.union #source])
    ESCAPE_CALLS    = Flow::CallPatternSet.new(%w[Regex.escape])
    MAX_RESOLUTIONS = 8
    PASS_THROUGH    = %w[join to_s downcase upcase strip]

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    def test(source, node : Crystal::StringInterpolation, frame : Flow::Frame)
      return unless frame.enclosing.last?.is_a?(Crystal::RegexLiteral)

      check(source, node, node, frame)
    end

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless node.name == "new" && Flow.constant_named?(node.obj, REGEX_CLASS, frame)
      return unless argument = source_argument(node)

      check(source, argument, argument, frame)
    end

    private def source_argument(call : Crystal::Call) : Crystal::ASTNode?
      named = call.named_args.try(&.find { |arg| arg.name == SOURCE_ARGUMENT })
      named ? named.value : call.args.first?
    end

    private def check(source, location : Crystal::ASTNode, value : Crystal::ASTNode, frame : Flow::Frame) : Nil
      unsafe = Flow.pieces(value).reject { |piece| safe?(piece, frame, MAX_RESOLUTIONS) }
      return if unsafe.empty?

      case unsafe.compact_map { |piece| traced_confidence(tracer, piece, frame, Confidence::Medium) }.max?
      when Confidence::Medium then report(source, location, REQUEST_MSG, Confidence::Medium)
      when Confidence::Low    then report(source, location, MAYBE_MSG, Confidence::Low)
      else                         report(source, location, MSG, Confidence::Low)
      end
    end

    private def safe?(piece : Crystal::ASTNode, frame : Flow::Frame, budget : Int32) : Bool
      return true if Flow.constant?(piece, frame) || Flow::Tracer.neutral?(piece) || SAFE_CALLS.matches?(piece, frame)
      return derived_from_constant?(piece, frame) unless piece.is_a?(Crystal::Var)
      return false unless budget > 0

      assignments = frame.lookup(piece.name).try(&.assignments)
      return false if assignments.nil? || assignments.empty?

      assignments.all? { |assignment| Flow.pieces(assignment.value).all? { |inner| safe?(inner, assignment.frame, budget - 1) } }
    end

    private def sources : Array(Flow::TaintSource)
      [request_source] of Flow::TaintSource
    end

    private def derived_from_constant?(piece : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless piece.is_a?(Crystal::Call) && piece.name.in?(PASS_THROUGH) && piece.block.nil?

      receiver = piece.obj
      return false unless receiver && Flow.constant?(receiver, frame)

      piece.args.all? { |argument| Flow.constant?(argument, frame) }
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new(sources, ESCAPE_CALLS)
    end
  end
end
