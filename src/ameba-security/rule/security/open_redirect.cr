require "../../support/header_writes"
require "../../support/request_data"

module Ameba::Rule::Security
  # A rule that disallows redirecting to a target that comes from request data.
  #
  # A link to the trusted site can then send the visitor to any other site. A
  # redirect to a request parameter has high confidence. A redirect to the
  # request path (`path`, `resource`, `uri`) or to a request header has medium
  # confidence: a path that starts with two slashes leaves the site, and a link
  # on another site cannot set a header (`Referer` and `Origin` only name the
  # page the visitor came from). Request data that follows a fixed start is not
  # reported: a local path (`/items/`), a host followed by a slash, a target
  # that starts with `?` or `#`, or an unknown value followed by `&`, which
  # already has a query. A value extended with `+=` is read together with each
  # value assigned before it. A redirect to a value that went through a call the
  # rule cannot see into, such as a project helper, has one level less, and so
  # has a value that the method checks before the call, or in the call when the
  # other side is a literal or a constant (`back.starts_with?("/") ? back : "/"`).
  # A value read with `query_one`, `query_all` or `scalar` of crystal-db is not
  # request data. With default settings only the high findings are reported;
  # `MinConfidence: Medium` and `MinConfidence: Low` show the audit findings. A
  # redirect call is a sink when it has no receiver, `self`, a context or a
  # response as receiver (`HTTP::Server::Response#redirect`, and the redirect
  # helpers of Kemal, Lucky, Amber, Marten, Athena and Grip), or when it writes
  # the `Location` header. Redirect helpers of other libraries are not known:
  # list them in `ExtraSinks`. The route methods of a Lucky action class
  # (`with`, `path`, `url`, `route`) build local addresses. Names ending in
  # `_path` or `_url` are taken as route helpers by naming convention when they
  # have no receiver and no request data in their arguments; a project can
  # change that list.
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
  #   ExtraSanitizers: []
  #   RouteHelperSuffixes: [_path, _url]
  # ```
  #
  # Reference: [CWE-601](https://cwe.mitre.org/data/definitions/601.html)
  class OpenRedirect < Base
    include Support::RequestData

    properties do
      since_version "0.1.0"
      description "Disallows redirecting to a target that comes from request data"
      min_confidence :high, as: Confidence
      extra_sinks [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
      extra_sanitizers [] of String, as: Array(String)
      route_helper_suffixes %w[_path _url], as: Array(String)
    end

    MSG_HIGH     = "Redirect target comes from request data; redirect to a local path or check the host against an allow-list"
    MSG_MEDIUM   = "Redirect target comes from the request path or a request header; redirect to a local path or check the host against an allow-list"
    MSG_INDIRECT = "Redirect target may come from request data that the rule cannot follow to its origin; redirect to a local path or check the host against an allow-list"
    MSG_CHECKED  = "Redirect target may come from request data; make sure the check rejects `//` and backslash prefixes"

    REDIRECT_NAMES         = %w[redirect redirect_to]
    REDIRECT_RESPONSES     = %w[Athena::HTTP::RedirectResponse.new AHTTP::RedirectResponse.new Athena::Framework::RedirectResponse.new ATH::RedirectResponse.new]
    SELF                   = "self"
    TARGET_ARGUMENT        = %w[to url location]
    LOCATION_HEADER        = "location"
    GET_HEADER             = "get_req_header"
    HEADERS                = "headers"
    STDLIB_PATH_MEMBERS    = %w[path resource uri hostname host_with_port]
    FRAMEWORK_PATH_MEMBERS = %w[full_path host]
    PATH_MEMBERS           = STDLIB_PATH_MEMBERS + FRAMEWORK_PATH_MEMBERS
    CHECK_METHODS          = %w[starts_with? in? includes? matches? =~ ==]
    DOUBLE_SLASH           = "//"
    LOCAL_PREFIX           = "/"
    # An unknown value that is continued with `&` already has a query.
    FIXED_HOST             = /\A(?:[a-z\0][a-z0-9+.\-\0]*:\/\/[^\/\\]+|[^\/\\:]+)(?:[\/?#]|(?<=\0)&)/i
    ROUTE_HELPERS          = %w[with path url route]
    PASS_THROUGH_CONSTANTS = %w[URI String URI::Params HTTP::Params Path]
    PARSE_CALL             = "URI.parse"
    PARSED_MEMBERS         = %w[host hostname path]
    MAX_DEPTH              = 8
    STORE_READS            = %w[#query_one #query_one? #query_all #scalar]
    PREFIX_ESCAPES         = ['/', '\\']
    SAME_DOCUMENT_STARTS   = ['?', '#']
    APPEND_OPERATOR        = "+"

    # Only says what a target is not.
    NEGATED_MATCH = "!~"

    record Piece, node : Crystal::ASTNode, frame : Flow::Frame, incoming : Bool = false

    @[YAML::Field(ignore: true)]
    private getter extra_sink_patterns : Flow::CallPatternSet { Flow::CallPatternSet.from_config(extra_sinks, REDIRECT_RESPONSES) }

    @[YAML::Field(ignore: true)]
    private getter sanitizer_patterns : Flow::CallPatternSet { Flow::CallPatternSet.from_config(extra_sanitizers, STORE_READS) }

    @[YAML::Field(ignore: true)]
    private getter tracer : Flow::Tracer do
      Flow::Tracer.new(request_sources, sanitizer_patterns, argument_methods: Flow::Tracer::JOINING_METHODS)
    end

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      targets(node, frame).each do |target|
        next unless reach = request_reach(target, frame)

        message, confidence = verdict(node, target, reach, frame)
        report(source, target, message, confidence)
      end
    end

    private def targets(call : Crystal::Call, frame : Flow::Frame) : Array(Crystal::ASTNode)
      found = Array(Crystal::ASTNode).new
      if call.name.in?(REDIRECT_NAMES) && documented_receiver?(call.obj, frame)
        argument_target(call).try { |target| found << target }
      elsif extra_sink_patterns.matches?(call, frame)
        call.args.first?.try { |target| found << target }
      end
      Support::HeaderWrites.of(call, frame).each do |write|
        found << write.value if write.text(frame).try(&.downcase) == LOCATION_HEADER
      end
      found
    end

    private def documented_receiver?(receiver : Crystal::ASTNode?, frame : Flow::Frame) : Bool
      return true if receiver.nil?
      return true if receiver.is_a?(Crystal::Var) && receiver.name == SELF

      Flow::Roots.context?(receiver, frame) || Flow::Roots.response?(receiver, frame)
    end

    private def argument_target(call : Crystal::Call) : Crystal::ASTNode?
      call.args.first? || call.named_args.try(&.find(&.name.in?(TARGET_ARGUMENT))).try(&.value)
    end

    private def verdict(call : Crystal::Call, target : Crystal::ASTNode, reach : Flow::Tracer::Reach, frame : Flow::Frame) : {String, Confidence}
      origin = reach.origin
      medium = medium_source?(origin, frame)
      level = medium ? Confidence::Medium : Confidence::High
      level = step(level) unless reach.direct
      checked = checked_choice?(target) || checked?(target, origin, call, frame)
      level = step(level) if checked
      level = step(level) if checked && path_member?(origin, frame) && double_slash_checked?(target, origin, call, frame)

      {message_for(reach, medium, checked), level}
    end

    private def message_for(reach : Flow::Tracer::Reach, medium : Bool, checked : Bool) : String
      return MSG_CHECKED if checked
      return MSG_INDIRECT unless reach.direct

      medium ? MSG_MEDIUM : MSG_HIGH
    end

    private def step(level : Confidence) : Confidence
      level.lower || Confidence::Low
    end

    private def medium_source?(origin : Crystal::ASTNode, frame : Flow::Frame) : Bool
      request_header?(origin) || path_member?(origin, frame)
    end

    private def request_header?(origin : Crystal::ASTNode) : Bool
      current = origin
      while current.is_a?(Crystal::Call)
        return true if current.name == HEADERS || current.name == GET_HEADER

        current = current.obj
      end
      false
    end

    private def path_member?(origin : Crystal::ASTNode, frame : Flow::Frame) : Bool
      current = origin
      while current.is_a?(Crystal::Call) && (receiver = current.obj)
        return true if current.name.in?(PATH_MEMBERS) && Flow::Roots.request?(receiver, frame)

        current = receiver
      end
      false
    end

    private def request_reach(node : Crystal::ASTNode, frame : Flow::Frame, depth = 0) : Flow::Tracer::Reach?
      return if depth > MAX_DEPTH || route_helper?(node, frame)
      binding = assigned_local(node, frame)
      return variable_reach(node, binding, depth) if binding

      parts = Flow.pieces(node)
      return derived_reach(node, frame, depth) if parts.size == 1

      form_reach(parts.map { |part| Piece.new(part, frame) }, depth)
    end

    private def assigned_local(node : Crystal::ASTNode, frame : Flow::Frame) : Flow::Binding?
      return unless node.is_a?(Crystal::Var)

      binding = frame.lookup(node.name)
      binding unless binding.nil? || binding.assignments.empty?
    end

    private def variable_reach(variable : Crystal::ASTNode, binding : Flow::Binding, depth : Int32) : Flow::Tracer::Reach?
      indirect = nil
      target_forms(variable, binding).each do |form|
        next unless found = form_reach(form, depth)
        return found if found.direct

        indirect ||= found
      end
      indirect
    end

    private def target_forms(variable : Crystal::ASTNode, binding : Flow::Binding) : Array(Array(Piece))
      appended = appended_values(binding.frame)
      appends, plain = binding.assignments.partition { |assignment| appended.any?(&.same?(assignment.value)) }
      incoming = [Piece.new(variable, binding.frame, incoming: true)]
      forms = [incoming] + plain.map { |assignment| [Piece.new(assignment.value, assignment.frame)] }
      appends.each do |append|
        starts = plain.select { |assignment| precedes?(assignment.value, append.value) }
        heads = starts.empty? ? [incoming] : starts.map { |start| pieces_of(start) }
        heads.each { |head| forms << head + pieces_of(append) }
      end
      forms
    end

    private def pieces_of(assignment : Flow::Assignment) : Array(Piece)
      Flow.pieces(assignment.value).map { |node| Piece.new(node, assignment.frame) }
    end

    private def precedes?(first : Crystal::ASTNode, second : Crystal::ASTNode) : Bool
      before, after = first.location, second.location
      return true unless before && after

      Flow.position(before) < Flow.position(after)
    end

    private def appended_values(frame : Flow::Frame) : Array(Crystal::ASTNode)
      collector = AppendCollector.new
      frame.node.accept(collector)
      collector.values
    end

    private def form_reach(form : Array(Piece), depth : Int32) : Flow::Tracer::Reach?
      form.each_with_index do |piece, index|
        next unless found = piece_reach(piece, depth)

        return fixed_prefix?(form.first(index).map(&.node)) ? nil : found
      end
      nil
    end

    private def piece_reach(piece : Piece, depth : Int32) : Flow::Tracer::Reach?
      return request_reach(piece.node, piece.frame, depth + 1) unless piece.incoming

      return Flow::Tracer::Reach.new(piece.node, Flow::Tracer::Route::Direct) if request_source.matches?(piece.node, piece.frame)

      Flow::Tracer::Reach.new(piece.node, Flow::Tracer::Route::HandedIn) if request_source.handed_in?(piece.node, piece.frame)
    end

    private def derived_reach(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Flow::Tracer::Reach?
      return unless reach = tracer.reach(node, frame)
      return request_reach(node.body, frame, depth + 1) if node.is_a?(Crystal::ExceptionHandler)
      return reach if !reach.direct || reach.origin.same?(node) || !node.is_a?(Crystal::Call)

      receiver = node.obj
      candidates = receiver.is_a?(Crystal::Path) ? constant_arguments(receiver, node, frame) : receiver_candidates(node)
      candidates.each do |candidate|
        found = request_reach(candidate, frame, depth + 1)
        return found if found
      end
      nil
    end

    private def constant_arguments(receiver : Crystal::Path, call : Crystal::Call, frame : Flow::Frame) : Array(Crystal::ASTNode)
      pass_through = PASS_THROUGH_CONSTANTS.any? { |name| Flow.constant_named?(receiver, name, frame) }
      pass_through ? call.args : Array(Crystal::ASTNode).new
    end

    private def receiver_candidates(call : Crystal::Call) : Array(Crystal::ASTNode)
      candidates = Array(Crystal::ASTNode).new
      call.obj.try { |receiver| candidates << receiver }
      candidates.concat(call.args) if call.name.in?(Flow::Tracer::JOINING_METHODS)
      candidates
    end

    private def fixed_prefix?(parts : Array(Crystal::ASTNode)) : Bool
      text = Flow.text(parts)
      return true if text[0]?.in?(SAME_DOCUMENT_STARTS)
      return text.size >= 2 && !text[1].in?(PREFIX_ESCAPES) if text.starts_with?(LOCAL_PREFIX)

      FIXED_HOST.matches?(text)
    end

    private def route_helper?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless node.is_a?(Crystal::Call)
      return node.name.in?(ROUTE_HELPERS) if node.obj.is_a?(Crystal::Path)

      convention_helper?(node) && Flow.argument_values(node).none? { |value| tracer.reach(value, frame) }
    end

    private def convention_helper?(call : Crystal::Call) : Bool
      call.obj.nil? && route_helper_suffixes.any? { |suffix| call.name.ends_with?(suffix) }
    end

    private def checked_choice?(target : Crystal::ASTNode) : Bool
      return false unless target.is_a?(Crystal::If) && target.else.is_a?(Crystal::StringLiteral | Crystal::Path)

      passes_check?(target.cond, target.then.to_s)
    end

    private def passes_check?(condition : Crystal::ASTNode, value : String) : Bool
      case condition
      when Crystal::And
        passes_check?(condition.left, value) || passes_check?(condition.right, value)
      when Crystal::Call
        condition.name != NEGATED_MATCH && Flow::ValueChecks.check?(condition, Set{value})
      else
        false
      end
    end

    private def checked?(target : Crystal::ASTNode, origin : Crystal::ASTNode, call : Crystal::Call, frame : Flow::Frame) : Bool
      checks = scope_checks(frame)
      checks.checked?(seeds_of(target, origin, frame, checks), call)
    end

    private def double_slash_checked?(target : Crystal::ASTNode, origin : Crystal::ASTNode, call : Crystal::Call, frame : Flow::Frame) : Bool
      checks = scope_checks(frame)
      finder = DoubleSlashFinder.new(seeds_of(target, origin, frame, checks), call.location)
      frame.unit.node.accept(finder)
      finder.found?
    end

    private def scope_checks(frame : Flow::Frame) : Flow::ValueChecks
      Flow::ValueChecks.new(frame.unit.node) { |form| derived_forms(form) }
    end

    private def derived_forms(form : String) : Array(String)
      return Array(String).new if form.includes?(PARSE_CALL) || PARSED_MEMBERS.any? { |member| form.ends_with?(".#{member}") }

      parsed = "#{PARSE_CALL}(#{form})"
      [parsed] + PARSED_MEMBERS.flat_map { |member| ["#{form}.#{member}", "#{parsed}.#{member}", "(#{parsed}).#{member}"] }
    end

    private def seeds_of(target : Crystal::ASTNode, origin : Crystal::ASTNode, frame : Flow::Frame, checks : Flow::ValueChecks) : Set(String)
      seeds = Set(String).new
      ([target, origin] + Flow.pieces(target) + receiver_chain(target)).each { |node| seeds.concat(checks.seeds(node, frame)) }
      seeds
    end

    private def receiver_chain(node : Crystal::ASTNode) : Array(Crystal::ASTNode)
      chain = Array(Crystal::ASTNode).new
      current = node
      while current.is_a?(Crystal::Call) && (receiver = current.obj)
        chain << receiver
        current = receiver
      end
      chain
    end

    private class AppendCollector < Crystal::Visitor
      getter values = Array(Crystal::ASTNode).new

      def visit(node : Crystal::OpAssign) : Bool
        values << node.value if node.op == APPEND_OPERATOR
        true
      end

      def visit(node : Crystal::ASTNode) : Bool
        true
      end
    end

    private class DoubleSlashFinder < Crystal::Visitor
      getter? found = false

      def initialize(@forms : Set(String), @before : Crystal::Location?)
      end

      def visit(node : Crystal::Call)
        @found ||= check?(node) && preceding?(node)
        !@found
      end

      def visit(node : Crystal::ASTNode)
        !@found
      end

      private def check?(call : Crystal::Call) : Bool
        return false unless call.name.in?(CHECK_METHODS)

        operands = call.args.map(&.as(Crystal::ASTNode))
        call.obj.try { |obj| operands << obj }
        operands.any? { |operand| @forms.includes?(operand.to_s) } && operands.any?(&.to_s.includes?(DOUBLE_SLASH))
      end

      private def preceding?(call : Crystal::Call) : Bool
        limit = @before
        location = call.location
        return true unless limit && location

        Flow.position(location) < Flow.position(limit)
      end
    end
  end
end
