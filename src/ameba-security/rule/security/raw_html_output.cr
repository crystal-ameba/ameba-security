require "../../support/text_fields"

module Ameba::Rule::Security
  # A rule that disallows writing unescaped values into the page with a raw output.
  #
  # HTML builders escape what they print, but some outputs write their
  # argument as it is: Lucky's `raw` ("Adds string directly to the rendered
  # HTML with no escaping") and `Marten::Template::SafeString.new` (a string
  # that "should not be automatically escaped at rendering time"). A value that
  # holds markup breaks out of the page text, so it has to be escaped or
  # sanitized before it is passed to one of them.
  #
  # With default settings the rule reports request data only. A common text
  # field such as `name` or `bio` is medium, and any other value that is not
  # known to be safe HTML is low. The raw path, query and method and the `Host`
  # and `User-Agent` headers of the visitor's own request, and request data that
  # went through a method the rule cannot see into, are one level lower than
  # other request data. `to_json` is not an HTML escape, so it has the level of
  # the value it is called on.
  #
  # `RawHelpers` holds Lucky's `raw`, and a project can add its own raw
  # helpers. The names in `EscapeHelpers`, `Sanitizers`, `RouteHelperSuffixes`,
  # `SafeNames` and `TextFieldNames` are common naming conventions that a
  # project can change.
  # A value that passes through a policy of the Sanitize library
  # (`Sanitize::Policy::HTMLSanitizer.common.process(html)`) is safe. Other
  # unescaped outputs, such as `view <<`, are not covered.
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
  # raw POLICY.process(params["bio"])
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
  #   EscapeHelpers: [HTML.escape, h, escape_html]
  #   Sanitizers: [render, rendered, ecr, content_for, yield_content, embed, partial, translate, t, URI.encode_path, URI.encode_path_segment, URI.encode_www_form, HTTP::Params.encode]
  #   RouteHelperSuffixes: [_path, _url]
  #   SafeNames: [id, index, idx, _id, token, _token]
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
  class RawHtmlOutput < Base
    include Support::TextFields

    text_field_properties do
      since_version "0.1.0"
      description "Disallows writing unescaped values into the page with a raw output helper"
      min_confidence :high, as: Confidence
      raw_helpers ["raw"] of String, as: Array(String)
    end

    MSG_REQUEST = "Request data is written into the page as raw HTML; escape it or use the escaping output helper"
    MSG_MAY     = "Request data may be written into the page as raw HTML; escape it or use the escaping output helper"
    MSG_TEXT    = "Text field may be written into the page as raw HTML; escape it or use the escaping output helper"
    MSG         = "Value may reach the page as raw HTML; escape it, or sanitize the HTML first"

    SAFE_STRING = Flow::CallPattern.parse("Marten::Template::SafeString.new")
    SELF_NAME   = "self"

    private record Finding, piece : Crystal::ASTNode, confidence : Confidence, message : String

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless argument = raw_argument(node, frame)

      finding = findings(Flow.pieces(argument), frame).max_by?(&.confidence)
      report(source, finding.piece, finding.message, finding.confidence) if finding
    end

    private def findings(pieces : Array(Crystal::ASTNode), frame : Flow::Frame) : Array(Finding)
      pieces.compact_map do |piece|
        if request = request_finding(piece, frame)
          Finding.new(piece, request.confidence, request.direct ? MSG_REQUEST : MSG_MAY)
        elsif !html_safe?(piece, frame)
          text_field?(piece) ? Finding.new(piece, Confidence::Medium, MSG_TEXT) : Finding.new(piece, Confidence::Low, MSG)
        end
      end
    end

    private def raw_argument(call : Crystal::Call, frame : Flow::Frame) : Crystal::ASTNode?
      return unless call.args.size == 1 && call.block.nil?

      argument = call.args.first
      return if argument.is_a?(Crystal::Splat)

      argument if raw_helper_call?(call) || SAFE_STRING.matches?(call, frame)
    end

    private def raw_helper_call?(call : Crystal::Call) : Bool
      receiver = call.obj
      call.name.in?(raw_helpers) && (receiver.nil? || (receiver.is_a?(Crystal::Var) && receiver.name == SELF_NAME))
    end
  end
end
