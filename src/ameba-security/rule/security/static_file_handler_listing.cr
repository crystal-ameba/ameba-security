module Ameba::Rule::Security
  # A rule that disallows static file handlers that list directory contents.
  #
  # The standard handler shows the content of every folder it serves unless
  # the code turns that off. A handler is reported when it is created with
  # fewer than three positional arguments and no `directory_listing` argument,
  # or with the literal `true` in that place. A value that is not a literal
  # is not reported. Handlers in the `Kemal` namespace never list folders.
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
  #   MinConfidence: High
  # ```
  #
  # Reference: [CWE-548](https://cwe.mitre.org/data/definitions/548.html)
  class StaticFileHandlerListing < Base
    properties do
      since_version "0.1.0"
      description "Disallows static file handlers that list directory contents"
    end

    MSG = "Static file handler lists directory contents by default; pass `directory_listing: false`"

    HANDLER_NAME     = "StaticFileHandler"
    SAFE_NAMESPACE   = "Kemal"
    CONSTRUCTOR      = "new"
    LISTING_ARGUMENT = "directory_listing"
    LISTING_POSITION = 2

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless handler_constructor?(node)
      return unless listing?(node)

      report(source, node, MSG, Confidence::High)
    end

    private def handler_constructor?(call : Crystal::Call) : Bool
      receiver = call.obj
      return false unless call.name == CONSTRUCTOR && receiver.is_a?(Crystal::Path)

      receiver.names.last == HANDLER_NAME && !receiver.names.includes?(SAFE_NAMESPACE)
    end

    private def listing?(call : Crystal::Call) : Bool
      return false if call.args.any?(Crystal::Splat) || call.named_args.try(&.any?(Crystal::DoubleSplat))

      value = listing_value(call)
      value.nil? || (value.is_a?(Crystal::BoolLiteral) && value.value)
    end

    private def listing_value(call : Crystal::Call) : Crystal::ASTNode?
      call.named_args.try(&.find { |arg| arg.name == LISTING_ARGUMENT }).try(&.value) || call.args[LISTING_POSITION]?
    end
  end
end
