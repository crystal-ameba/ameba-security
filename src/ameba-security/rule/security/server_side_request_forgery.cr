require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows using request data as the address of an outbound HTTP request.
  #
  # The server then fetches whatever address the client names, including
  # internal services. Calls to `HTTP::Client`, `Crest` and `Halite` are
  # checked. An address with a fixed scheme and host and a dynamic path is
  # not reported.
  #
  # Request data that reaches the address has high confidence. When the
  # method also checks the value or its host first, the confidence is low,
  # because such a check may still let private addresses through.
  #
  # For example, this is considered invalid:
  #
  # ```
  # HTTP::Client.get(params["url"])
  # HTTP::Client.get("https://#{params["host"]}/items")
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # HTTP::Client.get("https://api.example.com/items/#{params["id"]}")
  # HTTP::Client.get(url) if ALLOWED_HOSTS.includes?(URI.parse(url).host)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/ServerSideRequestForgery:
  #   Enabled: true
  #   MinConfidence: High
  #   ExtraSinks: []
  #   ExtraSources: []
  #   Sanitizers: []
  # ```
  #
  # Reference: [CWE-918](https://cwe.mitre.org/data/definitions/918.html)
  class ServerSideRequestForgery < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows using request data as the address of an outbound request"
      extra_sinks [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
      sanitizers [] of String, as: Array(String)
    end

    MSG         = "Request data is used as the address of an outbound request; check the host against an allow-list first"
    CHECKED_MSG = "Request data may reach the address of an outbound request; make sure the host check also rejects private addresses"

    VERBS        = %w[get post put patch delete head options exec]
    CLIENTS      = %w[HTTP::Client Crest Halite]
    CLIENT_CALLS = Flow::CallPatternSet.new(CLIENTS.flat_map { |client| VERBS.map { |verb| "#{client}.#{verb}" } })
    NEW_CALL     = Flow::CallPatternSet.new(%w[HTTP::Client.new])
    EXEC_NAME    = "exec"
    NEW_NAMES    = %w[host uri]

    HOST_METHOD = "host"
    PARSE_CALL  = "URI.parse"

    STRING_CONVERSIONS = %w[to_s to_str]

    HOST_PREFIX = /\A[A-Za-z][A-Za-z0-9+.\-]*:\/\/[^\/?#]+\//
    MAX_DEPTH   = 8

    @[YAML::Field(ignore: true)]
    @extra_sink_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @sanitizer_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless address = address_argument(node)
      return if fixed_host?(address, frame, 0)
      return unless tracer.origin(address, frame)

      if host_checked?(address, frame)
        report(source, address, CHECKED_MSG, Confidence::Low)
      else
        report(source, address, MSG, Confidence::High)
      end
    end

    private def address_argument(call : Crystal::Call) : Crystal::ASTNode?
      case
      when CLIENT_CALLS.matches?(call)        then verb_address(call)
      when NEW_CALL.matches?(call)            then constructor_address(call)
      when extra_sink_patterns.matches?(call) then call.args.first?
      end
    end

    private def verb_address(call : Crystal::Call) : Crystal::ASTNode?
      return call.args[1]? || call.args.first? if call.name == EXEC_NAME

      call.args.first?
    end

    private def constructor_address(call : Crystal::Call) : Crystal::ASTNode?
      call.args.first? || call.named_args.try(&.find(&.name.in?(NEW_NAMES))).try(&.value)
    end

    private def fixed_host?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH
      return host_prefix?(node) if Flow.composed?(node)
      return false unless node.is_a?(Crystal::Var)

      assignments = frame.lookup(node.name).try(&.assignments) || Array(Flow::Assignment).new
      !assignments.empty? && assignments.all? { |assignment| fixed_host?(assignment.value, assignment.frame, depth + 1) }
    end

    private def host_prefix?(node : Crystal::ASTNode) : Bool
      leading = Flow.pieces(node).first?
      leading.is_a?(Crystal::StringLiteral) && HOST_PREFIX.matches?(leading.value)
    end

    private def host_checked?(address : Crystal::ASTNode, frame : Flow::Frame) : Bool
      checks = Flow::ValueChecks.new(frame.root.node) { |form| derived_forms(form) }
      seeds = checks.seeds(address, frame)
      unwrapped(address).try { |inner| seeds << inner.to_s }
      checks.checked?(seeds)
    end

    private def unwrapped(address : Crystal::ASTNode) : Crystal::ASTNode?
      return unless address.is_a?(Crystal::Call) && address.name.in?(STRING_CONVERSIONS)

      address.obj
    end

    private def derived_forms(form : String) : Array(String)
      parsed = "#{PARSE_CALL}(#{form})"
      ["#{form}.#{HOST_METHOD}", parsed, "(#{parsed}).#{HOST_METHOD}"]
    end

    private def extra_sink_patterns : Flow::CallPatternSet
      @extra_sink_patterns ||= Flow::CallPatternSet.from_config(extra_sinks)
    end

    private def sanitizer_patterns : Flow::CallPatternSet
      @sanitizer_patterns ||= Flow::CallPatternSet.from_config(sanitizers)
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource, sanitizer_patterns)
    end
  end
end
