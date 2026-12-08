require "../../support/request_data"

module Ameba::Rule::Security
  # A rule that disallows using request data as the address of an outbound HTTP request.
  #
  # The server then fetches whatever address the client names, including
  # internal services. Class-level calls of `HTTP::Client`, `Crest` and
  # `Halite` are checked with the verbs each documents, also the Halite
  # chains that end in a verb (`Halite.headers(...).get(url)`) and a `URI`
  # built from request data. Calls on a client object are not covered. An
  # address whose scheme and host are fixed before the first dynamic part
  # (for example a constant that holds them, followed by `/`) is not reported.
  #
  # With default settings request data that is seen reaching the address is
  # reported. A call that passes request data to a method of the same project
  # that uses its parameter as the address of an outbound request is reported
  # at the call, with high confidence when the data is seen directly and with
  # medium confidence when it went through other calls. A call is matched to
  # one method by its receiver and name, up to three methods deep. A method
  # that only appends its parameter to a fixed host, or that checks the host
  # itself, is not followed. A value that a project method returned, or that
  # went into a `gsub` replacement, is reported at medium confidence ("may").
  # When the method checks the value or its host before the call, the level
  # drops one step, because such a check may still let private addresses
  # through.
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
    include Support::RequestData

    properties do
      since_version "0.1.0"
      description "Disallows using request data as the address of an outbound request"
      extra_sinks [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
      sanitizers [] of String, as: Array(String)
    end

    MSG         = "Request data is used as the address of an outbound request; check the host against an allow-list first"
    MAY_MSG     = "Request data may be used as the address of an outbound request; check the host against an allow-list first"
    CHECKED_MSG = "Request data may reach the address of an outbound request; make sure the host check also rejects private addresses"

    CALL_MSG     = "Request data is passed to a method that uses it as the address of an outbound request %s; check the host against an allow-list first"
    CALL_MAY_MSG = "Request data may be passed to a method that uses it as the address of an outbound request %s; check the host against an allow-list first"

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

    ADDRESS_NAMES    = %w[url uri endpoint]
    ARGUMENT_METHODS = Flow::Tracer::ARGUMENT_METHODS - Flow::Tracer::REPLACEMENT_METHODS

    HOST_METHOD = "host"
    PARSE_CALL  = "URI.parse"

    STRING_CONVERSION = "to_s"

    SINK_NAMES = (STDLIB_VERBS + CREST_VERBS + HALITE_VERBS + %w[new exec execute request endpoint]).uniq!
    HINT_BASE  = %w[HTTP::Client Crest Halite]
    NAME_SPLIT = /[.#]/

    CLOSED_HOST = /\A[A-Za-z][A-Za-z0-9+.\-]*:\/\/[^\/?#]+\//
    MAX_DEPTH   = 8

    @[YAML::Field(ignore: true)]
    @extra_sink_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @sanitizer_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    @[YAML::Field(ignore: true)]
    @helper_options : Flow::HelperOptions?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      address = address_argument(node, frame)
      return check_address(source, node, address, frame) if address
      return if node.args.empty? && !node.named_args.try(&.present?)

      frame.helpers.reaches(node).each { |reach| check_reach(source, node, reach, frame) }
    end

    protected def helper_index(source : Source) : Flow::HelperIndex
      project_helper_index(source, sanitizer_patterns, helper_options) { |node, frame| dangerous_addresses(node, frame) }
    end

    private def dangerous_addresses(node : Crystal::ASTNode, frame : Flow::Frame) : Array(Crystal::ASTNode)
      found = Array(Crystal::ASTNode).new
      return found unless node.is_a?(Crystal::Call)

      address = address_argument(node, frame)
      found << address if address && !fixed_host?(address, frame, 0) && !host_checked?(address, frame, node)
      found
    end

    private def check_reach(source : Source, call : Crystal::Call, reach : Flow::HelperReach, frame : Flow::Frame) : Nil
      address = reach.argument
      return if fixed_host?(address, frame, 0)
      return unless found = address_reach(address, frame)

      confidence = found.direct ? Confidence::High : Confidence::Medium
      confidence = confidence.lower || Confidence::Low if host_checked?(address, frame, call)
      message = found.direct ? CALL_MSG : CALL_MAY_MSG
      report(source, address, message % reach.through, confidence)
    end

    private def helper_options : Flow::HelperOptions
      @helper_options ||= Flow::HelperOptions.new(scalar_parameters: false, hint: sink_hint, node_test: sink_node_test)
    end

    private def sink_hint : Regex
      Regex.new((HINT_BASE + extra_sink_names).map { |name| Regex.escape(name) }.join('|'))
    end

    private def sink_node_test : Proc(Crystal::ASTNode, Bool)
      names = SINK_NAMES + extra_sink_names
      ->(node : Crystal::ASTNode) { node.is_a?(Crystal::Call) && node.name.in?(names) }
    end

    private def extra_sink_names : Array(String)
      extra_sinks.compact_map(&.split(NAME_SPLIT).last?.presence)
    end

    private def check_address(source : Source, node : Crystal::Call, address : Crystal::ASTNode, frame : Flow::Frame) : Nil
      return if fixed_host?(address, frame, 0)
      return unless reach = address_reach(address, frame)

      confidence = reach.direct ? Confidence::High : Confidence::Medium
      if host_checked?(address, frame, node)
        report(source, address, CHECKED_MSG, confidence.lower || Confidence::Low)
      else
        report(source, address, reach.direct ? MSG : MAY_MSG, confidence)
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

      assignments = inner.is_a?(Crystal::Var) ? frame.lookup(inner.name).try(&.assignments) : nil
      return [{node, frame}] if assignments.nil? || assignments.empty?

      assignments.flat_map { |assignment| traced_nodes(assignment.value, assignment.frame, depth + 1) }
    end

    private def uri_host_parts(call : Crystal::Call) : Array(Crystal::ASTNode)
      named = call.named_args.try(&.select(&.name.in?(URI_HOST_NAMES)).map(&.value)) || Array(Crystal::ASTNode).new
      call.args.first(URI_HOST_SLOTS) + named
    end

    private def fixed_host?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH
      return closed_host?(node, frame, depth) if Flow.composed?(node)
      return false unless node.is_a?(Crystal::Var)

      assignments = frame.lookup(node.name).try(&.assignments) || Array(Flow::Assignment).new
      !assignments.empty? && assignments.all? { |assignment| fixed_host?(assignment.value, assignment.frame, depth + 1) }
    end

    private def closed_host?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      prefix = String.build do |text|
        Flow.pieces(node).each do |piece|
          literal = literal_text(piece, frame, depth)
          break unless literal

          text << literal
        end
      end
      CLOSED_HOST.matches?(prefix)
    end

    private def literal_text(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : String?
      return if depth > MAX_DEPTH

      case node
      when Crystal::StringLiteral then node.value
      when Crystal::Path
        value = frame.constants.resolve(node)
        literal_text(value, frame, depth + 1) unless value.same?(node)
      when Crystal::Var
        assignments = frame.lookup(node.name).try(&.assignments)
        assignment = assignments.try(&.first?)
        literal_text(assignment.value, assignment.frame, depth + 1) if assignment && assignments.try(&.size) == 1
      else
        return unless Flow.composed?(node)

        pieces = Flow.pieces(node)
        parts = pieces.compact_map { |piece| literal_text(piece, frame, depth + 1) }
        parts.join if parts.size == pieces.size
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

    private def extra_sink_patterns : Flow::CallPatternSet
      @extra_sink_patterns ||= Flow::CallPatternSet.from_config(extra_sinks)
    end

    private def sanitizer_patterns : Flow::CallPatternSet
      @sanitizer_patterns ||= Flow::CallPatternSet.from_config(sanitizers)
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource, sanitizer_patterns, Flow::Tracer::NEUTRAL_METHODS, ARGUMENT_METHODS)
    end
  end
end
