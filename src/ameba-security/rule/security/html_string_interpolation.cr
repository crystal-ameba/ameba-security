require "./html_safety"

module Ameba::Rule::Security
  # A rule that disallows interpolating unescaped values into HTML strings.
  #
  # Markup built in a string has no template engine that could escape the
  # values. A value that holds markup or a quote breaks out of the page text
  # or of an attribute, so it has to be escaped when it is put in the string.
  #
  # A value that comes from request data has high confidence, and any other
  # unescaped value has low confidence. So the rule reports only request data
  # by default, and `MinConfidence: Low` turns it into an audit of every
  # string that builds HTML.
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
  #   EscapeHelpers: [HTML.escape, h, escape_html, sanitize]
  #   SafeHelpers: [render, rendered, ecr, content_for, yield_content, embed, partial, translate, t]
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
  class HtmlStringInterpolation < Base
    include HtmlSafety

    html_safety_properties do
      since_version "0.1.0"
      description "Disallows interpolating unescaped values into HTML strings"
    end

    MSG         = "Value is interpolated into HTML and may not be escaped; wrap it in `HTML.escape`"
    REQUEST_MSG = "Request data is interpolated into HTML without escaping; wrap it in `HTML.escape`"

    PLACEHOLDER = '\0'
    CODE_SPAN   = '`'
    SCRIPT_TAG  = "script"
    CLOSING_TAG = "</"
    TAG_PATTERN = /\A<\/?([a-zA-Z][a-zA-Z0-9]*)(?=[\s>\/])/
    ELEMENTS    = %w[
      a p div span b i em strong h1 h2 h3 h4 h5 h6 ul ol li table tr td th img script style link meta
      form input select option textarea button label title body html head pre code iframe video audio
      source br
    ]

    private record Tag, name : String, closing : Bool do
      def script? : Bool
        !closing && name == SCRIPT_TAG
      end
    end

    def test(source, node : Crystal::StringInterpolation, frame : Flow::Frame)
      check(source, node, frame)
    end

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      check(source, node, frame) if Flow.concatenation?(node)
    end

    private def check(source : Source, node : Crystal::ASTNode, frame : Flow::Frame) : Nil
      return if nested?(frame)

      unsafe = unsafe_pieces(Flow.pieces(node), frame)
      return if unsafe.empty?

      request = unsafe.find { |piece| request_data?(piece, frame) }
      if request
        report(source, request, REQUEST_MSG, Confidence::High)
      else
        report(source, unsafe.first, MSG, Confidence::Low)
      end
    end

    private def nested?(frame : Flow::Frame) : Bool
      parent = frame.enclosing.last?
      parent.is_a?(Crystal::StringInterpolation) || parent.is_a?(Crystal::RegexLiteral) || (!parent.nil? && Flow.concatenation?(parent))
    end

    private def unsafe_pieces(pieces : Array(Crystal::ASTNode), frame : Flow::Frame) : Array(Crystal::ASTNode)
      text = ""
      pieces.compact_map do |piece|
        if piece.is_a?(Crystal::StringLiteral)
          text += piece.value
          next
        end

        tag = last_tag(text)
        text += PLACEHOLDER
        piece if tag && (request_data?(piece, frame) || !html_safe?(piece, frame, tag.script?))
      end
    end

    private def last_tag(text : String) : Tag?
      start = text.rindex('<')
      return unless start

      tag = text[start..]
      match = TAG_PATTERN.match(tag)
      return if match.nil? || tag.includes?(CODE_SPAN)

      name = match[1].downcase
      Tag.new(name, tag.starts_with?(CLOSING_TAG)) if name.in?(ELEMENTS)
    end
  end
end
