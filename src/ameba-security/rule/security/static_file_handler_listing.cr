module Ameba::Rule::Security
  # A rule that disallows static file handlers that list directory contents.
  #
  # `HTTP::StaticFileHandler` shows the content of every folder it serves unless
  # the code turns that off. Whether that matters depends on what the folder
  # holds, which the rule cannot see, so this is an audit rule and reports
  # nothing by default. A handler created with fewer than three positional
  # arguments and no `directory_listing` argument has medium confidence. An
  # explicit `directory_listing: true`, or the Kemal setting `serve_static`
  # with `"dir_listing" => true`, has low confidence. Kemal's own handler ignores
  # the constructor argument and lists a folder only when `dir_listing` is on, which
  # is off by default. A value that is not a literal is not reported, and a subclass
  # of the handler is not followed.
  #
  # For example, this is considered invalid:
  #
  # ```
  # HTTP::StaticFileHandler.new("./public")
  # HTTP::StaticFileHandler.new("./public", directory_listing: true)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # HTTP::StaticFileHandler.new("./public", directory_listing: false)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/StaticFileHandlerListing:
  #   Enabled: true
  #   MinConfidence: Low
  # ```
  #
  # Reference: [CWE-548](https://cwe.mitre.org/data/definitions/548.html)
  #
  # Docs: [HTTP::StaticFileHandler](https://crystal-lang.org/api/latest/HTTP/StaticFileHandler.html), [Kemal](https://github.com/kemalcr/kemal)
  class StaticFileHandlerListing < Base
    properties do
      since_version "0.1.0"
      description "Disallows static file handlers that list directory contents"
    end

    MSG_DEFAULT  = "Static file handler lists directory contents by default; pass `directory_listing: false`"
    MSG_EXPLICIT = "Static file handler is set to list directory contents; make sure the folder holds nothing private"
    MSG_KEMAL    = "Kemal is set to list directory contents; make sure the public folder holds nothing private"

    HANDLER_TYPE     = "HTTP::StaticFileHandler"
    CONSTRUCTOR      = "new"
    LISTING_ARGUMENT = "directory_listing"
    LISTING_POSITION = 2
    KEMAL_SETTING    = "serve_static"
    KEMAL_ASSIGNER   = "serve_static="
    KEMAL_OPTION     = "dir_listing"

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      if handler_constructor?(node, frame)
        check_handler(source, node)
      elsif kemal_setting?(node)
        check_kemal(source, node)
      end
    end

    private def check_handler(source : Source, call : Crystal::Call) : Nil
      return if call.args.any?(Crystal::Splat) || call.named_args.try(&.any?(Crystal::DoubleSplat))

      value = listing_value(call)
      if value.nil?
        report(source, call, MSG_DEFAULT, Confidence::Medium)
      elsif listing_on?(value)
        report(source, call, MSG_EXPLICIT, Confidence::Low)
      end
    end

    private def check_kemal(source : Source, call : Crystal::Call) : Nil
      options = call.args.first?
      return unless options.is_a?(Crystal::HashLiteral)

      report(source, call, MSG_KEMAL, Confidence::Low) if options.entries.any? { |entry| listing_entry?(entry) }
    end

    private def listing_entry?(entry : Crystal::HashLiteral::Entry) : Bool
      key = entry.key
      key.is_a?(Crystal::StringLiteral) && key.value == KEMAL_OPTION && listing_on?(entry.value)
    end

    private def handler_constructor?(call : Crystal::Call, frame : Flow::Frame) : Bool
      call.name == CONSTRUCTOR && Flow.constant_named?(call.obj, HANDLER_TYPE, frame)
    end

    private def kemal_setting?(call : Crystal::Call) : Bool
      call.name == KEMAL_ASSIGNER || (call.name == KEMAL_SETTING && call.obj.nil?)
    end

    private def listing_on?(value : Crystal::ASTNode) : Bool
      value.is_a?(Crystal::BoolLiteral) && value.value
    end

    private def listing_value(call : Crystal::Call) : Crystal::ASTNode?
      call.named_args.try(&.find { |arg| arg.name == LISTING_ARGUMENT }).try(&.value) || call.args[LISTING_POSITION]?
    end
  end
end
