module Ameba::Rule::Security
  # A rule that disallows an HTTP client that can wait forever.
  #
  # The standard client has no timeouts unless the code sets them, so one slow
  # server can hold a fiber, and the request it serves, for good. A client
  # created with `HTTP::Client.new` is accepted when the same method sets a
  # timeout. The class-level calls such as `HTTP::Client.get` cannot take
  # timeouts at all.
  #
  # This rule reports nothing by default. Its findings have low confidence.
  #
  # For example, this is considered invalid:
  #
  # ```
  # HTTP::Client.get(url)
  # client = HTTP::Client.new(uri)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # client = HTTP::Client.new(uri)
  # client.connect_timeout = 5.seconds
  # client.read_timeout = 30.seconds
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/HttpClientWithoutTimeouts:
  #   Enabled: true
  #   MinConfidence: High
  # ```
  #
  # Reference: [CWE-1088](https://cwe.mitre.org/data/definitions/1088.html)
  class HttpClientWithoutTimeouts < Base
    properties do
      since_version "0.1.0"
      description "Disallows an HTTP client that can wait forever"
    end

    MSG = "HTTP client has no timeouts; set `connect_timeout` and `read_timeout`"

    CLIENT_PATH    = %w[HTTP Client]
    VERBS          = %w[get post put patch delete head exec]
    TIMEOUT_NAMES  = %w[connect_timeout read_timeout write_timeout dns_timeout]
    TIMEOUT_SETTER = TIMEOUT_NAMES.map { |name| "#{name}=" }

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless client_class?(node.obj)

      case node.name
      when "new"       then report(source, node, MSG, Confidence::Low) unless timeout_set?(frame)
      when .in?(VERBS) then report(source, node, MSG, Confidence::Low)
      end
    end

    private def client_class?(node : Crystal::ASTNode?) : Bool
      node.is_a?(Crystal::Path) && node.names.last(2) == CLIENT_PATH
    end

    private def timeout_set?(frame : Flow::Frame) : Bool
      return true if TIMEOUT_SETTER.any? { |name| frame.root.calls?(name) }

      collector = NamedArgumentCollector.new
      frame.root.node.accept(collector)
      collector.names.any?(&.in?(TIMEOUT_NAMES))
    end

    private class NamedArgumentCollector < Crystal::Visitor
      getter names = Set(String).new

      def visit(node : Crystal::NamedArgument) : Bool
        names << node.name
        true
      end

      def visit(node : Crystal::ASTNode) : Bool
        true
      end
    end
  end
end
