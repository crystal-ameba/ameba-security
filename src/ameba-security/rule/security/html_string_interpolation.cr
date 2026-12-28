require "../../support/html_safety"

module Ameba::Rule::Security
  # A rule that disallows interpolating unescaped values into HTML strings.
  #
  # Markup built in a string has no template engine that could escape the
  # values. A value that holds markup or a quote breaks out of the page text
  # or of an attribute, so it has to be escaped when it is put in the string.
  # A string counts as HTML when a value follows a tag of the HTML standard or
  # a custom element (a name with a hyphen). Interpolation, `+`, the `%`
  # operator, `sprintf` and `join` on an array literal are followed;
  # `String.build` and `<<` chains are not.
  #
  # With default settings the rule reports request data only (the raw path,
  # query and method and the `Host` and `User-Agent` headers of the visitor's
  # own request, and request data that went through a method the rule cannot see
  # into, are medium). Any other unescaped value is low, so `MinConfidence: Low`
  # turns the rule into an audit of every string that builds HTML. `to_json` is
  # not an HTML escape, so it has the level of the value it is called on, and a
  # value escaped with `HTML.escape` inside a script block is reported one level
  # lower.
  #
  # The names in `EscapeHelpers`, `Sanitizers`, `RouteHelperSuffixes` and
  # `SafeNames` are common naming conventions, not standard library methods:
  # a project can change them.
  #
  # The rule is disabled by default, see Accuracy in the README.
  #
  # For example, this is considered invalid:
  #
  # ```
  # io << "<a href=\"#{params["url"]}\">#{params["name"]}</a>"
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # io << "<a href=\"#{HTML.escape(params["url"])}\">#{HTML.escape(params["name"])}</a>"
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/HtmlStringInterpolation:
  #   Enabled: true
  #   MinConfidence: High
  #   EscapeHelpers: [HTML.escape, h, escape_html]
  #   Sanitizers: [render, rendered, ecr, content_for, yield_content, embed, partial, translate, t, URI.encode_path, URI.encode_path_segment, URI.encode_www_form, HTTP::Params.encode]
  #   RouteHelperSuffixes: [_path, _url]
  #   SafeNames: [id, index, idx, _id, token, _token]
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
  class HtmlStringInterpolation < Base
    include Support::HtmlSafety

    html_safety_properties do
      since_version "0.1.0"
      description "Disallows interpolating unescaped values into HTML strings"
      min_confidence :high, as: Confidence
      enabled false
    end

    MSG         = "Value is interpolated into HTML and may not be escaped; wrap it in `HTML.escape`"
    MSG_REQUEST = "Request data is interpolated into HTML without escaping; wrap it in `HTML.escape`"
    MSG_MAY     = "Request data may be interpolated into HTML without escaping; wrap it in `HTML.escape`"
    MSG_SCRIPT  = "HTML escaping does not make a value safe in a script block; pass the data in an escaped attribute instead"

    PLACEHOLDER = '\0'
    SCRIPT_TAG  = "script"
    CLOSING_TAG = "</"
    CUSTOM_MARK = '-'
    TAG_PATTERN = /\A<\/?([a-zA-Z][a-zA-Z0-9\-]*)(?=[\s>\/])/
    ELEMENTS    = %w[
      a abbr address area article aside audio b base bdi bdo blockquote body br button canvas caption cite
      code col colgroup data datalist dd del details dfn dialog div dl dt em embed fieldset figcaption figure
      footer form h1 h2 h3 h4 h5 h6 head header hgroup hr html i iframe img input ins kbd label legend li link
      main map mark math menu meta meter nav noscript object ol optgroup option output p picture pre
      progress q rp rt ruby s samp script search section select slot small source span strong style sub summary
      sup svg table tbody td template textarea tfoot th thead time title tr track u ul var video wbr
    ]

    private record Finding, piece : Crystal::ASTNode, confidence : Confidence, message : String do
      # At the same level, an unescaped value matters more than an escaped one in a script block.
      def rank : {Confidence, Int32}
        {confidence, message == MSG_SCRIPT ? 0 : 1}
      end
    end

    private record Tag, name : String, closing : Bool do
      def script? : Bool
        !closing && name == SCRIPT_TAG
      end
    end

    def test(source, node : Crystal::StringInterpolation, frame : Flow::Frame)
      check(source, node, frame)
    end

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      check(source, node, frame) if Flow.composed?(node)
    end

    private def check(source : Source, node : Crystal::ASTNode, frame : Flow::Frame) : Nil
      return if nested?(frame)

      finding = findings(Flow.pieces(node), frame).max_by?(&.rank)
      report(source, finding.piece, finding.message, finding.confidence) if finding
    end

    private def nested?(frame : Flow::Frame) : Bool
      parent = frame.enclosing.last?
      parent.is_a?(Crystal::StringInterpolation) || parent.is_a?(Crystal::RegexLiteral) || (!parent.nil? && Flow.composed?(parent))
    end

    private def findings(pieces : Array(Crystal::ASTNode), frame : Flow::Frame) : Array(Finding)
      text = ""
      pieces.compact_map do |piece|
        if piece.is_a?(Crystal::StringLiteral)
          text += piece.value
          next
        end

        tag = last_tag(text)
        text += PLACEHOLDER
        finding_for(piece, frame, tag.script?) if tag
      end
    end

    private def finding_for(piece : Crystal::ASTNode, frame : Flow::Frame, script : Bool) : Finding?
      if request = request_finding(piece, frame, script)
        return Finding.new(piece, request.confidence, request_message(request))
      end
      return if html_safe?(piece, frame, script)

      escaped = script && escaped_for_script?(piece, frame)
      Finding.new(piece, Confidence::Low, escaped ? MSG_SCRIPT : MSG)
    end

    private def request_message(finding : RequestFinding) : String
      return MSG_SCRIPT if finding.escaped

      finding.direct ? MSG_REQUEST : MSG_MAY
    end

    private def last_tag(text : String) : Tag?
      start = text.rindex('<')
      return unless start

      tag = text[start..]
      match = TAG_PATTERN.match(tag.scrub) || return

      name = match[1].downcase
      Tag.new(name, tag.starts_with?(CLOSING_TAG)) if name.in?(ELEMENTS) || name.includes?(CUSTOM_MARK)
    end
  end
end
