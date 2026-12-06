require "./text_fields"

module Ameba::Rule::Security
  # A rule that disallows writing unescaped values into the page with a raw output helper.
  #
  # HTML builders escape what they print, and `raw` is the one helper that
  # writes its argument as it is. A value that holds markup breaks out of the
  # page text, so it has to be escaped or sanitized before it is passed to `raw`.
  #
  # Request data that reaches `raw` has high confidence. A common text field
  # such as `name` or `bio` has medium confidence, and any other value that is
  # not known to be safe HTML has low confidence. So only the first shape is
  # reported by default.
  #
  # For example, this is considered invalid:
  #
  # ```
  # raw params["bio"]
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # text params["bio"]
  # raw sanitize(params["bio"])
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/RawHtmlOutput:
  #   Enabled: true
  #   MinConfidence: High
  #   RawHelpers: [raw]
  #   TextFieldNames: [name, title, description, display_name, message, error, flash, comment, bio]
  #   EscapeHelpers: [HTML.escape, h, escape_html, sanitize]
  #   SafeHelpers: [render, rendered, ecr, content_for, yield_content, embed, partial, translate, t]
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
  class RawHtmlOutput < Base
    include TextFields

    text_field_properties do
      since_version "0.1.0"
      description "Disallows writing unescaped values into the page with a raw output helper"
      raw_helpers ["raw"] of String, as: Array(String)
    end

    MSG_REQUEST = "Request data is written into the page as raw HTML; escape it or use the escaping output helper"
    MSG_TEXT    = "Text field may be written into the page as raw HTML; escape it or use the escaping output helper"
    MSG         = "Value may reach the page as raw HTML; escape it, or sanitize the HTML first"

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless raw_call?(node)

      pieces = Flow.pieces(node.args.first)
      if request = pieces.find { |piece| request_data?(piece, frame) }
        report(source, request, MSG_REQUEST, Confidence::High)
      else
        report_unsafe(source, pieces.reject { |piece| html_safe?(piece, frame) })
      end
    end

    private def report_unsafe(source : Source, unsafe : Array(Crystal::ASTNode)) : Nil
      if text = unsafe.find { |piece| text_field?(piece) }
        report(source, text, MSG_TEXT, Confidence::Medium)
      elsif other = unsafe.first?
        report(source, other, MSG, Confidence::Low)
      end
    end

    private def raw_call?(call : Crystal::Call) : Bool
      call.obj.nil? &&
        call.name.in?(raw_helpers) &&
        call.args.size == 1 &&
        call.named_args.nil? &&
        call.block.nil? &&
        !call.args.first.is_a?(Crystal::Splat)
    end
  end
end
