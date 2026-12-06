require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows redirecting to a target that comes from request data.
  #
  # A link to the trusted site can then send the visitor to any other site.
  # A redirect to a request parameter has high confidence. A redirect to the
  # `Referer` or `Origin` header has medium confidence, and a redirect to a
  # value that the method checks first has low confidence, so
  # `MinConfidence: Medium` and `MinConfidence: Low` show the audit findings.
  #
  # For example, this is considered invalid:
  #
  # ```
  # env.redirect(env.params.query["next"])
  # response.headers["Location"] = params["return_to"]
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # env.redirect("/users/#{id}")
  # env.redirect(safe_return_path(env.params.query["next"]))
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/OpenRedirect:
  #   Enabled: true
  #   MinConfidence: High
  #   ExtraSinks: []
  #   ExtraSources: []
  #   SafeHelpers: []
  # ```
  #
  # Reference: [CWE-601](https://cwe.mitre.org/data/definitions/601.html)
  class OpenRedirect < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows redirecting to a target that comes from request data"
      extra_sinks [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
      safe_helpers [] of String, as: Array(String)
    end

    HIGH_MSG   = "Redirect target comes from request data; redirect to a local path or check the host against an allow-list"
    MEDIUM_MSG = "Redirect target comes from a request header; redirect to a local path or check the host against an allow-list"
    LOW_MSG    = "Redirect target may come from request data; make sure the check rejects `//` and backslash prefixes"

    REDIRECT_NAMES         = %w[redirect redirect_to]
    TARGET_ARGUMENT        = %w[to url location]
    LOCATION_HEADER        = "location"
    HEADERS                = "headers"
    HEADER_ADD             = "add"
    HEADER_SET             = "[]="
    GET_HEADER             = "get_req_header"
    HEADER_READERS         = %w[[] []? fetch get_req_header]
    ORIGIN_HEADERS         = %w[referer referrer origin]
    CHECK_METHODS          = %w[starts_with? in? includes? matches? =~ ==]
    LOCAL_PREFIX           = "/"
    UNKNOWN_PIECE          = "X"
    FIXED_HOST             = /\A(?:[a-z][a-z0-9+.\-]*:\/\/[^\/\\]+|[^\/\\:]+)[\/?#]/i
    ROUTE_SUFFIX           = "_path"
    ROUTE_HELPERS          = %w[with path url route]
    LOCAL_MEMBERS          = %w[path resource full_path hostname]
    HOST_HEADERS           = %w[host x-forwarded-host]
    PASS_THROUGH_CONSTANTS = %w[URI String Params Path]
    MAX_DEPTH              = 8
    LOOKUPS                = %w[#raw_query #query_one #query_one? #query_all #scalar #find #find? #find_by #find_by?]
    PREFIX_ESCAPES         = ['/', '\\']

    @[YAML::Field(ignore: true)]
    @extra_sink_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @safe_helper_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless target = target_of(node)
      return unless origin = request_origin(target, frame)
      return if local_origin?(origin)

      report(source, target, *verdict(origin, frame))
    end

    private def target_of(call : Crystal::Call) : Crystal::ASTNode?
      case
      when call.name.in?(REDIRECT_NAMES)      then argument_target(call)
      when location_header_write?(call)       then call.args[1]?
      when location_header_add?(call)         then call.args[1]?
      when extra_sink_patterns.matches?(call) then call.args.first?
      end
    end

    private def argument_target(call : Crystal::Call) : Crystal::ASTNode?
      call.args.first? || call.named_args.try(&.find(&.name.in?(TARGET_ARGUMENT))).try(&.value)
    end

    private def location_header_write?(call : Crystal::Call) : Bool
      call.name == HEADER_SET && headers_receiver?(call.obj) && location_name?(call.args.first?)
    end

    private def location_header_add?(call : Crystal::Call) : Bool
      call.name == HEADER_ADD && headers_receiver?(call.obj) && location_name?(call.args.first?)
    end

    private def headers_receiver?(node : Crystal::ASTNode?) : Bool
      node.is_a?(Crystal::Call) && node.name == HEADERS
    end

    private def location_name?(node : Crystal::ASTNode?) : Bool
      node.is_a?(Crystal::StringLiteral) && node.value.downcase == LOCATION_HEADER
    end

    private def verdict(origin : Crystal::ASTNode, frame : Flow::Frame) : {String, Confidence}
      return {LOW_MSG, Confidence::Low} if checked?(origin, frame)
      return {MEDIUM_MSG, Confidence::Medium} if origin_header?(origin)

      {HIGH_MSG, Confidence::High}
    end

    private def origin_header?(origin : Crystal::ASTNode) : Bool
      request_header?(origin, ORIGIN_HEADERS)
    end

    private def request_header?(origin : Crystal::ASTNode, names : Array(String)) : Bool
      return false unless origin.is_a?(Crystal::Call) && origin.name.in?(HEADER_READERS)
      return false unless origin.name == GET_HEADER || headers_receiver?(origin.obj)

      name = origin.args.first?
      name.is_a?(Crystal::StringLiteral) && name.value.downcase.in?(names)
    end

    private def request_origin(node : Crystal::ASTNode, frame : Flow::Frame, depth = 0) : Crystal::ASTNode?
      return if depth > MAX_DEPTH || route_helper?(node)
      return variable_origin(node, frame, depth) if assigned_local?(node, frame)

      composed_origin(node, frame, depth)
    end

    private def assigned_local?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless node.is_a?(Crystal::Var)

      binding = frame.lookup(node.name)
      !binding.nil? && !binding.assignments.empty?
    end

    private def variable_origin(variable : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Crystal::ASTNode?
      binding = frame.lookup(variable.as(Crystal::Var).name).as(Flow::Binding)
      appended = appended_values(binding.frame)
      binding.assignments.each do |assignment|
        next if appended.any?(&.same?(assignment.value))

        origin = request_origin(assignment.value, assignment.frame, depth + 1)
        return origin if origin
      end
      nil
    end

    private def appended_values(frame : Flow::Frame) : Array(Crystal::ASTNode)
      collector = AppendCollector.new
      frame.node.accept(collector)
      collector.values
    end

    private def composed_origin(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Crystal::ASTNode?
      parts = Flow.pieces(node)
      return derived_origin(node, frame, depth) if parts.size == 1

      parts.each_with_index do |part, index|
        origin = request_origin(part, frame, depth + 1)
        next unless origin

        return fixed_prefix?(parts[0...index]) ? nil : origin
      end
      nil
    end

    private def derived_origin(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Crystal::ASTNode?
      origin = tracer.origin(node, frame)
      return unless origin
      return request_origin(node.body, frame, depth + 1) if node.is_a?(Crystal::ExceptionHandler)
      return origin if origin.same?(node) || !node.is_a?(Crystal::Call)

      receiver = node.obj
      candidates = receiver.is_a?(Crystal::Path) ? constant_arguments(receiver, node) : receiver_candidates(node)
      candidates.each do |candidate|
        found = request_origin(candidate, frame, depth + 1)
        return found if found
      end
      nil
    end

    private def constant_arguments(receiver : Crystal::Path, call : Crystal::Call) : Array(Crystal::ASTNode)
      receiver.names.last.in?(PASS_THROUGH_CONSTANTS) ? call.args : Array(Crystal::ASTNode).new
    end

    private def receiver_candidates(call : Crystal::Call) : Array(Crystal::ASTNode)
      candidates = Array(Crystal::ASTNode).new
      call.obj.try { |receiver| candidates << receiver }
      candidates.concat(call.args) if call.name.in?(Flow::Tracer::ARGUMENT_METHODS)
      candidates
    end

    private def fixed_prefix?(parts : Array(Crystal::ASTNode)) : Bool
      text = parts.join { |part| part.is_a?(Crystal::StringLiteral) ? part.value : UNKNOWN_PIECE }
      return text.size >= 2 && !text[1].in?(PREFIX_ESCAPES) if text.starts_with?(LOCAL_PREFIX)

      FIXED_HOST.matches?(text)
    end

    private def route_helper?(node : Crystal::ASTNode) : Bool
      return false unless node.is_a?(Crystal::Call)

      node.name.ends_with?(ROUTE_SUFFIX) || (node.obj.is_a?(Crystal::Path) && node.name.in?(ROUTE_HELPERS))
    end

    private def local_origin?(origin : Crystal::ASTNode) : Bool
      return true if request_header?(origin, HOST_HEADERS)

      current = origin
      while current.is_a?(Crystal::Call) && (receiver = current.obj)
        return true if current.name.in?(LOCAL_MEMBERS)

        current = receiver
      end
      false
    end

    private def checked?(origin : Crystal::ASTNode, frame : Flow::Frame) : Bool
      finder = CheckFinder.new(tracer, frame, origin.to_s)
      method_scope(frame).node.accept(finder)
      finder.found?
    end

    private def method_scope(frame : Flow::Frame) : Flow::Frame
      return frame.root if frame.root.node.is_a?(Crystal::Def)

      current = frame
      while parent = current.parent
        break if parent.root?

        current = parent
      end
      current
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource, safe_helper_patterns)
    end

    private def extra_sink_patterns : Flow::CallPatternSet
      @extra_sink_patterns ||= Flow::CallPatternSet.from_config(extra_sinks)
    end

    private def safe_helper_patterns : Flow::CallPatternSet
      @safe_helper_patterns ||= Flow::CallPatternSet.from_config(safe_helpers, LOOKUPS)
    end

    private class AppendCollector < Crystal::Visitor
      getter values = Array(Crystal::ASTNode).new

      def visit(node : Crystal::OpAssign) : Bool
        values << node.value
        true
      end

      def visit(node : Crystal::ASTNode) : Bool
        true
      end
    end

    private class CheckFinder < Crystal::Visitor
      getter? found = false

      def initialize(@tracer : Flow::Tracer, @frame : Flow::Frame, @origin : String)
      end

      def visit(node : Crystal::Call)
        @found ||= check?(node)
        !@found
      end

      def visit(node : Crystal::ASTNode)
        !@found
      end

      private def check?(call : Crystal::Call) : Bool
        return false unless call.name.in?(CHECK_METHODS)

        operands = call.args.dup
        call.obj.try { |obj| operands << obj }
        operands.any? { |operand| @tracer.origin(operand, @frame).try(&.to_s) == @origin }
      end
    end
  end
end
