module Ameba::Rule::Security
  # A rule that disallows an HTTP client that can wait forever.
  #
  # The standard client has no timeouts unless the code sets them, so one slow
  # server can hold a fiber, and the request it serves, for good. A client
  # created with `HTTP::Client.new` is accepted when the variable that holds it
  # (or the block parameter) gets both `connect_timeout=` and `read_timeout=`;
  # the message names the missing one. The class-level calls such as
  # `HTTP::Client.get` cannot take timeouts at all and are reported.
  #
  # This rule reports nothing by default: every finding has low confidence, so
  # set `MinConfidence: Low` to see them. A client reached through
  # `include HTTP` (written as `Client`) is not covered.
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
  #   MinConfidence: Low
  # ```
  #
  # Reference: [CWE-1088](https://cwe.mitre.org/data/definitions/1088.html)
  #
  # Docs: [HTTP::Client](https://crystal-lang.org/api/latest/HTTP/Client.html)
  class HttpClientWithoutTimeouts < Base
    properties do
      since_version "0.1.0"
      description "Disallows an HTTP client that can wait forever"
    end

    ONE_SHOT_MSG = "Class-level HTTP request cannot set timeouts; use `HTTP::Client.new` and set `connect_timeout` and `read_timeout`"
    MISSING_MSG  = "HTTP client has no %s; set %s"

    CLIENT_CLASS     = "HTTP::Client"
    CLIENT_VERBS     = %w[get post put patch delete head options exec]
    REQUIRED_SETTERS = %w[connect_timeout= read_timeout=]
    NEW_METHOD       = "new"
    TAP_METHOD       = "tap"

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless Flow.constant_named?(node.obj, CLIENT_CLASS, frame)

      if node.name == NEW_METHOD
        check_client(source, node, frame)
      elsif node.name.in?(CLIENT_VERBS)
        report(source, node, ONE_SHOT_MSG, Confidence::Low)
      end
    end

    private def check_client(source : Source, call : Crystal::Call, frame : Flow::Frame) : Nil
      scope, receiver = client_scope(call, frame)
      missing = REQUIRED_SETTERS - (scope ? setters_on(scope, receiver) : Array(String).new)
      return if missing.empty?

      report(source, call, missing_message(missing), Confidence::Low)
    end

    private def client_scope(call : Crystal::Call, frame : Flow::Frame) : {Crystal::ASTNode?, String?}
      block = call.block
      return {block.body, block.args.first?.try(&.name)} if block

      holder = frame.enclosing.reverse_each.find { |node| !node.is_a?(Crystal::If | Crystal::Unless) }
      case holder
      when Crystal::Assign then {frame.unit.node, holder.target.to_s}
      when Crystal::Call   then tap_scope(holder, call)
      else                      {nil, nil}
      end
    end

    private def tap_scope(holder : Crystal::Call, call : Crystal::Call) : {Crystal::ASTNode?, String?}
      block = holder.block
      return {nil, nil} unless holder.name == TAP_METHOD && holder.obj.same?(call) && block

      {block.body, block.args.first?.try(&.name)}
    end

    private def setters_on(scope : Crystal::ASTNode, receiver : String?) : Array(String)
      return Array(String).new unless receiver

      collector = SetterCollector.new(receiver)
      scope.accept(collector)
      collector.names.to_a
    end

    private def missing_message(missing : Array(String)) : String
      setters = missing.map(&.chomp('='))
      nouns = setters.map { |name| "#{name.chomp("_timeout")} timeout" }
      MISSING_MSG % {nouns.join(" and no "), setters.map { |name| "`#{name}`" }.join(" and ")}
    end

    private class SetterCollector < Crystal::Visitor
      getter names = Set(String).new

      def initialize(@receiver : String)
      end

      def visit(node : Crystal::Call) : Bool
        names << node.name if node.obj.try(&.to_s) == @receiver
        true
      end

      def visit(node : Crystal::ASTNode) : Bool
        true
      end
    end
  end
end
