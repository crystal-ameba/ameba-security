require "../../support/request_data"

module Ameba::Rule::Security
  # A rule that disallows using request data as the address of an outbound HTTP request.
  #
  # The server then fetches whatever address the client names, including
  # internal services.
  #
  # - High: request data reaches the address.
  # - Medium: the value went through a project method or a `gsub` replacement,
  #   or the address is the request line itself (`URI.parse(request.resource)`),
  #   as in a forward proxy.
  #
  # A value or host that the method checks before the call is reported one
  # level lower. Request data after a fixed host is not reported. Class-level
  # calls of `HTTP::Client`, `Crest` and `Halite` and a `URI` built from
  # request data are checked; calls on a client object are not.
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
  #   ExtraSanitizers: []
  # ```
  #
  # Reference: [CWE-918](https://cwe.mitre.org/data/definitions/918.html)
  class ServerSideRequestForgery < Base
    include Support::RequestData

    properties do
      since_version "0.1.0"
      description "Disallows using request data as the address of an outbound request"
      min_confidence :high, as: Confidence
      extra_sinks [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
      extra_sanitizers [] of String, as: Array(String)
    end

    MSG         = "Request data is used as the address of an outbound request; check the host against an allow-list first"
    MSG_MAY     = "Request data may be used as the address of an outbound request; check the host against an allow-list first"
    MSG_CHECKED = "Request data may reach the address of an outbound request; make sure the host check also rejects private addresses"

    STDLIB_VERBS   = %w[get post put patch delete head options]
    CREST_VERBS    = %w[get delete post put patch options head]
    HALITE_VERBS   = %w[get head put post patch delete options]
    HALITE         = "Halite"
    HALITE_REQUEST = "Halite.request"
    ENDPOINT_NAME  = "endpoint"

    ADDRESS_FIRST = Flow::CallPatternSet.new(
      STDLIB_VERBS.map { |verb| "HTTP::Client.#{verb}" } +
      CREST_VERBS.flat_map { |verb| ["Crest.#{verb}", "Crest::Request.#{verb}"] } +
      %w[Crest::Resource.new]
    )
    ADDRESS_SECOND = Flow::CallPatternSet.new(%w[HTTP::Client.exec Crest::Request.execute Crest::Request.new Halite.request])
    NEW_CALL       = Flow::CallPatternSet.new(%w[HTTP::Client.new])
    URI_NEW        = Flow::CallPatternSet.new(%w[URI.new])
    NEW_NAMES      = %w[host uri]
    URI_HOST_NAMES = %w[scheme host]
    URI_HOST_SLOTS = 2

    ADDRESS_NAMES = %w[url uri endpoint]

    HOST_METHOD     = "host"
    PARSE_CALL      = "URI.parse"
    URI_PARSE       = Flow::CallPattern.parse(PARSE_CALL)
    RESOURCE_METHOD = "resource"

    STRING_CONVERSION = "to_s"

    # `//` or `:/` after an unknown start may still belong to the scheme.
    CLOSED_HOST = /\A(?:[^\/?#]*\/\/[^\/?#]+|\0[^\/?#]*(?!\/\/)(?<!:))[\/?#]/
    MAX_DEPTH   = 8

    @[YAML::Field(ignore: true)]
    private getter extra_sink_patterns : Flow::CallPatternSet { Flow::CallPatternSet.from_config(extra_sinks) }

    @[YAML::Field(ignore: true)]
    private getter sanitizer_patterns : Flow::CallPatternSet { Flow::CallPatternSet.from_config(extra_sanitizers) }

    @[YAML::Field(ignore: true)]
    private getter tracer : Flow::Tracer do
      Flow::Tracer.new(request_sources, sanitizer_patterns, argument_methods: Flow::Tracer::JOINING_METHODS)
    end

    # No method is neutral in a host: a number from the request still chooses the port or the machine.
    @[YAML::Field(ignore: true)]
    private getter host_tracer : Flow::Tracer do
      Flow::Tracer.new(request_sources, sanitizer_patterns, neutral_methods: Array(String).new)
    end

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless address = address_argument(node, frame)
      return if fixed_host?(address, frame, 0)
      return unless reach = address_reach(address, frame)

      confidence = reach.direct && !request_target?(address, frame) ? Confidence::High : Confidence::Medium
      if host_checked?(address, frame, node)
        report(source, address, MSG_CHECKED, confidence.lower || Confidence::Low)
      else
        report(source, address, reach.direct ? MSG : MSG_MAY, confidence)
      end
    end

    private def address_argument(call : Crystal::Call, frame : Flow::Frame) : Crystal::ASTNode?
      case
      when halite_verb?(call, frame)                 then halite_address(call)
      when ADDRESS_FIRST.matches?(call, frame)       then address_at(call, 0)
      when ADDRESS_SECOND.matches?(call, frame)      then address_at(call, 1)
      when NEW_CALL.matches?(call, frame)            then constructor_address(call)
      when extra_sink_patterns.matches?(call, frame) then call.args.first?
      end
    end

    private def halite_verb?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return false unless call.name.in?(HALITE_VERBS) || call.name == ENDPOINT_NAME

      chain_root_named?(call, HALITE, frame)
    end

    private def halite_address(call : Crystal::Call) : Crystal::ASTNode?
      address_at(call, 0) if call.name == ENDPOINT_NAME || !endpoint_chain?(call)
    end

    private def address_at(call : Crystal::Call, position : Int32) : Crystal::ASTNode?
      call.args[position]? || call.named_args.try(&.find(&.name.in?(ADDRESS_NAMES))).try(&.value)
    end

    private def endpoint_chain?(call : Crystal::Call) : Bool
      node = call.obj
      while node.is_a?(Crystal::Call)
        return true if node.name == ENDPOINT_NAME

        node = node.obj
      end
      false
    end

    private def chain_root_named?(call : Crystal::Call, name : String, frame : Flow::Frame) : Bool
      node = call.obj
      while node.is_a?(Crystal::Call)
        node = node.obj
      end
      Flow.constant_named?(node, name, frame)
    end

    private def constructor_address(call : Crystal::Call) : Crystal::ASTNode?
      call.args.first? || call.named_args.try(&.find(&.name.in?(NEW_NAMES))).try(&.value)
    end

    private def address_reach(address : Crystal::ASTNode, frame : Flow::Frame) : Flow::Tracer::Reach?
      reaches = traced_nodes(address, frame, 0).compact_map { |node, node_frame| tracer.reach(node, node_frame) }
      reaches.find(&.direct) || reaches.first?
    end

    private def traced_nodes(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Array({Crystal::ASTNode, Flow::Frame})
      inner = unwrapped(node) || node
      return [{node, frame}] if depth > MAX_DEPTH
      return uri_host_parts(inner).map { |part| {part, frame} } if inner.is_a?(Crystal::Call) && URI_NEW.matches?(inner, frame)

      assignments = inner.is_a?(Crystal::Var) ? frame.assignments(inner.name) : Array(Flow::Assignment).new
      return [{node, frame}] if assignments.empty?

      assignments.flat_map { |assignment| traced_nodes(assignment.value, assignment.frame, depth + 1) }
    end

    # A forward proxy fetches the address in its own request line: `URI.parse(request.resource)`.
    private def request_target?(address : Crystal::ASTNode, frame : Flow::Frame) : Bool
      traced_nodes(address, frame, 0).any? { |node, node_frame| target_read?(node, node_frame, 0) }
    end

    private def target_read?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH

      case node
      when Crystal::Var
        frame.assignments(node.name).any? { |assignment| target_read?(assignment.value, assignment.frame, depth + 1) }
      when Crystal::Call
        argument = node.args.first?
        return target_read?(argument, frame, depth + 1) if argument && URI_PARSE.matches?(node, frame)

        receiver = node.obj
        node.name == RESOURCE_METHOD && node.args.empty? && !receiver.nil? && Flow::Roots.request?(receiver, frame)
      else
        false
      end
    end

    private def uri_host_parts(call : Crystal::Call) : Array(Crystal::ASTNode)
      named = call.named_args.try(&.select(&.name.in?(URI_HOST_NAMES)).map(&.value)) || Array(Crystal::ASTNode).new
      call.args.first(URI_HOST_SLOTS) + named
    end

    private def fixed_host?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH
      return closed_host?(node, frame) if Flow.composed?(node)
      return false if !node.is_a?(Crystal::Var) || incoming_request_data?(node, frame)

      assignments = frame.assignments(node.name)
      !assignments.empty? && assignments.all? { |assignment| fixed_host?(assignment.value, assignment.frame, depth + 1) }
    end

    private def incoming_request_data?(variable : Crystal::Var, frame : Flow::Frame) : Bool
      binding = frame.lookup(variable.name)
      return false if binding.nil? || binding.kind.local? || binding.overwritten_before?(variable)

      !tracer.reach(variable, frame).nil?
    end

    private def closed_host?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      prefix = Flow.opened_pieces(node, frame).take_while { |piece, piece_frame| !request_data?(piece, piece_frame) }
      CLOSED_HOST.matches?(Flow.text(prefix.map(&.first)))
    end

    private def request_data?(piece : Crystal::ASTNode, frame : Flow::Frame) : Bool
      # The tracer follows what a method assigns to its own parameter only when that always runs.
      ([{piece, frame}] + traced_nodes(piece, frame, 0)).any? do |node, node_frame|
        !host_tracer.reach(node, node_frame).nil? || request_data_in_block?(node, node_frame)
      end
    end

    private def request_data_in_block?(piece : Crystal::ASTNode, frame : Flow::Frame) : Bool
      Flow::NodeFinder.found_in?(piece) do |node|
        next false unless node.is_a?(Crystal::Call) && (block = node.block)

        Flow::NodeFinder.found_in?(block.body) { |part| !host_tracer.reach(part, frame).nil? }
      end
    end

    private def host_checked?(address : Crystal::ASTNode, frame : Flow::Frame, call : Crystal::Call) : Bool
      checks = Flow::ValueChecks.new(frame.unit.node) { |form| derived_forms(form) }
      seeds = checks.seeds(address, frame)
      unwrapped(address).try { |inner| seeds << inner.to_s }
      checks.checked?(seeds, call)
    end

    private def unwrapped(address : Crystal::ASTNode) : Crystal::ASTNode?
      return unless address.is_a?(Crystal::Call) && address.name == STRING_CONVERSION

      address.obj
    end

    private def derived_forms(form : String) : Array(String)
      parsed = "#{PARSE_CALL}(#{form})"
      ["#{form}.#{HOST_METHOD}", parsed, "(#{parsed}).#{HOST_METHOD}"]
    end
  end
end
