require "./request_data"

module Ameba::Security::Support::SanitizePolicy
  NAMESPACE      = "Sanitize"
  PROCESS_METHOD = "process"
  MAX_HOPS       = 8

  def self.output?(node : Crystal::ASTNode, scope : AST::Scope, instance_names : Set(String) = Set(String).new) : Bool
    node.is_a?(Crystal::Call) && node.name == PROCESS_METHOD && policy?(node.obj, scope, instance_names, 0)
  end

  def self.policy?(node : Crystal::ASTNode?, scope : AST::Scope, instance_names : Set(String) = Set(String).new, depth : Int32 = 0) : Bool
    return false if node.nil? || depth > MAX_HOPS

    case node
    when Crystal::Path        then namespace?(node, scope) || constant_policy?(node, scope, instance_names, depth)
    when Crystal::Call        then policy?(node.obj, scope, instance_names, depth + 1)
    when Crystal::Var         then variable_policy?(node, scope, instance_names, depth)
    when Crystal::InstanceVar then variable_policy?(node, scope, instance_names, depth) || node.name.in?(instance_names)
    else                           false
    end
  end

  private def self.namespace?(path : Crystal::Path, scope : AST::Scope) : Bool
    scope.constants.canonical(path).try(&.first?) == NAMESPACE
  end

  private def self.constant_policy?(path : Crystal::Path, scope : AST::Scope, instance_names : Set(String), depth : Int32) : Bool
    value = scope.constants.resolve(path)
    !value.same?(path) && policy?(value, scope, instance_names, depth + 1)
  end

  private def self.variable_policy?(node : Crystal::Var | Crystal::InstanceVar, scope : AST::Scope, instance_names : Set(String), depth : Int32) : Bool
    assignments = scope.assignments(node.name)
    return false if assignments.empty?

    assignments.all? { |assignment| policy?(assignment.value, assignment.scope, instance_names, depth + 1) }
  end

  class PolicyAwareSet < Flow::CallPatternSet
    def initialize(@inner : Flow::CallPatternSet)
      super()
    end

    def matches?(node : Crystal::ASTNode) : Bool
      @inner.matches?(node)
    end

    def matches?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      @inner.matches?(node, scope) || SanitizePolicy.output?(node, scope)
    end
  end
end

module Ameba::Security::Support::HtmlSafety
  include RequestData

  macro html_safety_properties(&block)
    properties do
      {{ block.body }}
      escape_helpers ["HTML.escape", "h", "escape_html"] of String, as: Array(String)
      extra_sanitizers [] of String, as: Array(String)
      route_helper_suffixes ["_path", "_url"] of String, as: Array(String)
      safe_names ["id", "index", "idx", "_id", "token", "_token"] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
    end
  end

  RENDER_HELPERS        = %w[render rendered ecr content_for yield_content embed partial translate t]
  URL_ENCODERS          = %w[URI.encode_path URI.encode_path_segment URI.encode_www_form HTTP::Params.encode]
  SANITIZERS            = RENDER_HELPERS + URL_ENCODERS
  PASS_THROUGH          = %w[to_s not_nil! strip downcase upcase underscore gsub sub to_json to_pretty_json]
  STDLIB_RAW_MEMBERS    = %w[path query resource uri method]
  FRAMEWORK_RAW_MEMBERS = %w[full_path]
  RAW_REQUEST_MEMBERS   = STDLIB_RAW_MEMBERS + FRAMEWORK_RAW_MEMBERS
  HEADERS_MEMBER        = "headers"
  VISITOR_HEADERS       = %w[host user-agent]
  VALUE_GETTERS         = %w[
    []? dig? get? first? last? min? max? min_by? max_by? minmax? minmax_by? minmax_of? min_of? max_of? reduce?
    first_key? first_value? last_key? last_value? key_for? byte_at? byte_slice? lchop? rchop? hexbytes? pop? shift?
    as_s? as_a? as_h?
  ]
  PARAMETER_SETS    = %w[query_params form_params]
  PARAMETERS_MEMBER = "params"
  QUERY_MEMBER      = "query"
  SET_COPIES        = %w[to_s dup clone not_nil!]
  PREDICATE_SUFFIX  = "?"
  INDEX_METHOD      = "[]"
  SUFFIX_MARK       = '_'

  record RequestFinding, confidence : Confidence, direct : Bool, escaped : Bool

  def self.raw_request_member?(origin : Crystal::ASTNode, scope : AST::Scope) : Bool
    node = origin
    while node.is_a?(Crystal::Call) && (receiver = node.obj)
      return node.name.in?(RAW_REQUEST_MEMBERS) if Flow::Roots.request?(receiver, scope)

      node = receiver
    end
    false
  end

  # Adds the request data that another site cannot choose for a visitor.
  class VisitorDataSet < Flow::CallPatternSet
    def initialize(@inner : Flow::CallPatternSet)
      super()
    end

    def matches?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      @inner.matches?(node, scope) || HtmlSafety.raw_request_member?(node, scope) || visitor_header?(node, scope)
    end

    private def visitor_header?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      return false unless node.is_a?(Crystal::Call) && node.name.in?(HEADER_LOOKUPS)
      return false if node.block || node.block_arg

      headers, arguments = node.obj, Flow.argument_values(node)
      return false unless arguments.size == 1 && visitor_header_name?(arguments.first)

      headers.is_a?(Crystal::Call) && headers.name == HEADERS_MEMBER && own_request?(headers.obj, scope)
    end

    private def visitor_header_name?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::StringLiteral) && node.value.downcase.in?(VISITOR_HEADERS)
    end

    # A request in a variable can be one of a list, sent by somebody else.
    private def own_request?(node : Crystal::ASTNode?, scope : AST::Scope) : Bool
      node.is_a?(Crystal::Call) && node.name == Flow::Roots::REQUEST_MEMBER && Flow::Roots.request?(node, scope)
    end
  end

  @[YAML::Field(ignore: true)]
  private getter sanitizer_patterns : Flow::CallPatternSet { Flow::CallPatternSet.from_config(SANITIZERS + extra_sanitizers) }

  @[YAML::Field(ignore: true)]
  private getter escape_patterns : Flow::CallPatternSet { Flow::CallPatternSet.from_config(escape_helpers) }

  @[YAML::Field(ignore: true)]
  private getter html_stops : Flow::CallPatternSet do
    SanitizePolicy::PolicyAwareSet.new(Flow::CallPatternSet.from_config(escape_helpers + SANITIZERS + extra_sanitizers))
  end

  @[YAML::Field(ignore: true)]
  private getter html_tracer : Flow::Tracer { Flow::Tracer.new(request_sources, html_stops) }

  @[YAML::Field(ignore: true)]
  private getter script_tracer : Flow::Tracer { Flow::Tracer.new(request_sources, sanitizer_patterns) }

  protected def request_finding(expression : Crystal::ASTNode, scope : AST::Scope, script : Bool = false) : RequestFinding?
    return if encoded_for_html?(expression, scope, script)

    reach = (script ? script_tracer : html_tracer).reach(expression, scope)
    return unless reach
    return if reach.route.through_call? && html_safe?(expression, scope, script)

    level = reach.direct ? Confidence::High : Confidence::Medium
    level = level.lower || Confidence::Low if hard_to_exploit?(expression, reach.origin, scope, script)
    escaped = script && html_tracer.reach(expression, scope).nil?
    level = level.lower || Confidence::Low if escaped
    RequestFinding.new(level, reach.direct, escaped)
  end

  protected def html_safe?(node : Crystal::ASTNode, scope : AST::Scope, script : Bool = false) : Bool
    return true if encoded_for_html?(node, scope, script)

    html_safe?(node, scope, script, Set(AST::Variable).new)
  end

  protected def escaped_for_script?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
    html_safe?(node, scope, false) && !html_safe?(node, scope, true)
  end

  protected def final_name(node : Crystal::ASTNode) : String?
    case node
    when Crystal::Var         then node.name
    when Crystal::InstanceVar then node.name.lchop('@')
    when Crystal::Call        then call_name(node)
    end
  end

  private def hard_to_exploit?(expression : Crystal::ASTNode, origin : Crystal::ASTNode, scope : AST::Scope, script : Bool) : Bool
    # The tracer returns the first request data, so a raw path would hide a parameter printed after it.
    printed = HtmlSafety.raw_request_member?(origin, scope) ? Flow.opened_pieces(expression, scope) : [{expression, scope}]
    tracer = Flow::Tracer.new(request_sources, VisitorDataSet.new(script ? sanitizer_patterns : html_stops))
    printed.all? do |piece, piece_scope|
      reach = tracer.reach(piece, piece_scope)
      reach.nil? || whole_parameters?(piece, reach.origin, piece_scope)
    end
  end

  private def whole_parameters?(expression : Crystal::ASTNode, origin : Crystal::ASTNode, scope : AST::Scope) : Bool
    node = strip_pass_through(origin)
    return false unless node.is_a?(Crystal::Call) && node.args.empty? && strip_pass_through(expression).same?(node)

    receiver = node.obj
    return false unless receiver
    return node.name.in?(PARAMETER_SETS) if Flow::Roots.request?(receiver, scope)

    node.name == QUERY_MEMBER && receiver.is_a?(Crystal::Call) && receiver.name == PARAMETERS_MEMBER
  end

  private def encoded_for_html?(node : Crystal::ASTNode, scope : AST::Scope, script : Bool) : Bool
    !script && encoded_set?(node, scope, Set(AST::Variable).new)
  end

  private def encoded_set?(node : Crystal::ASTNode, scope : AST::Scope, visited : Set(AST::Variable)) : Bool
    case node
    when Crystal::Call then context_parameters?(node, scope) || encoded_copy?(node, scope, visited)
    when Crystal::Var
      every_assignment?(node, scope, visited) { |assignment| encoded_set?(assignment.value, assignment.scope, visited) }
    else
      false
    end
  end

  # Only the context surely holds the request of the standard library: Marten prints its `query_params` as raw text.
  private def context_parameters?(call : Crystal::Call, scope : AST::Scope) : Bool
    member = call.obj
    return false unless call.args.empty? && member.is_a?(Crystal::Call)
    return false unless (context = member.obj) && Flow::Roots.context?(context, scope)

    case member.name
    when PARAMETERS_MEMBER           then call.name == QUERY_MEMBER
    when Flow::Roots::REQUEST_MEMBER then call.name.in?(PARAMETER_SETS)
    else                                  false
    end
  end

  private def encoded_copy?(call : Crystal::Call, scope : AST::Scope, visited : Set(AST::Variable)) : Bool
    receiver = call.obj
    return false unless receiver && call.args.empty? && call.name.in?(SET_COPIES)

    encoded_set?(receiver, scope, visited)
  end

  private def strip_pass_through(node : Crystal::ASTNode) : Crystal::ASTNode
    while node.is_a?(Crystal::Call) && node.name.in?(PASS_THROUGH) && (receiver = node.obj)
      node = receiver
    end
    node
  end

  private def html_safe?(node : Crystal::ASTNode, scope : AST::Scope, script : Bool, visited : Set(AST::Variable)) : Bool
    return true if neutral_value?(node, scope, script)

    case node
    when Crystal::Nop         then true
    when Crystal::Expressions then node.expressions.last?.try { |last| html_safe?(last, scope, script, visited) } || false
    when Crystal::If, Crystal::Unless
      html_safe?(node.then, scope, script, visited) && html_safe?(node.else, scope, script, visited)
    when Crystal::Or   then safe_fallback?(node, scope, script, visited)
    when Crystal::Call then safe_call_result?(node, scope, script, visited)
    when Crystal::Var  then safe_variable?(node, scope, script, visited)
    else                    false
    end
  end

  private def safe_fallback?(node : Crystal::Or, scope : AST::Scope, script : Bool, visited : Set(AST::Variable)) : Bool
    return false if nilable_value?(node.left, scope, script)

    html_safe?(node.left, scope, script, visited) && html_safe?(node.right, scope, script, visited)
  end

  private def nilable_value?(node : Crystal::ASTNode, scope : AST::Scope, script : Bool) : Bool
    predicate?(node) && !known_value?(node, scope, script)
  end

  private def neutral_value?(node : Crystal::ASTNode, scope : AST::Scope, script : Bool) : Bool
    known_value?(node, scope, script) || predicate?(node)
  end

  private def known_value?(node : Crystal::ASTNode, scope : AST::Scope, script : Bool) : Bool
    return true if helper_call?(node, scope, script) || Flow.constant?(node, scope) || Flow::Tracer.neutral?(node)

    safe_name?(node) || constant_lookup?(node, scope)
  end

  private def helper_call?(node : Crystal::ASTNode, scope : AST::Scope, script : Bool) : Bool
    return false unless node.is_a?(Crystal::Call)
    return true if sanitizer_patterns.matches?(node, scope) || route_helper?(node)

    !script && (escape_patterns.matches?(node, scope) || SanitizePolicy.output?(node, scope))
  end

  private def route_helper?(call : Crystal::Call) : Bool
    call.obj.nil? && route_helper_suffixes.any? { |suffix| call.name.ends_with?(suffix) }
  end

  private def safe_call_result?(call : Crystal::Call, scope : AST::Scope, script : Bool, visited : Set(AST::Variable)) : Bool
    receiver = call.obj
    return false unless receiver && pass_through?(call)

    call.args.all? { |argument| Flow.constant?(argument, scope) } && html_safe?(receiver, scope, script, visited)
  end

  private def safe_variable?(var : Crystal::Var, scope : AST::Scope, script : Bool, visited : Set(AST::Variable)) : Bool
    every_assignment?(var, scope, visited) { |assignment| html_safe?(assignment.value, assignment.scope, script, visited) }
  end

  private def every_assignment?(var : Crystal::Var, scope : AST::Scope, visited : Set(AST::Variable), & : AST::Assignment -> Bool) : Bool
    variable = scope.find_variable(var.name)
    return false unless variable && variable.kind.local? && visited.add?(variable)

    variable.assignments.present? && variable.assignments.all? { |assignment| yield assignment }
  end

  private def safe_name?(node : Crystal::ASTNode) : Bool
    name = final_name(node)
    !name.nil? && safe_names.any? { |entry| entry.starts_with?(SUFFIX_MARK) ? name.ends_with?(entry) : name == entry }
  end

  private def predicate?(node : Crystal::ASTNode) : Bool
    node.is_a?(Crystal::Call) && node.name.ends_with?(PREDICATE_SUFFIX) && !node.name.in?(VALUE_GETTERS)
  end

  private def constant_lookup?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
    node.is_a?(Crystal::Call) && node.obj.is_a?(Crystal::Path) && node.args.all? { |argument| Flow.constant?(argument, scope) }
  end

  private def pass_through?(call : Crystal::Call) : Bool
    call.name.in?(PASS_THROUGH) && !call.obj.nil?
  end

  private def call_name(call : Crystal::Call) : String?
    key = call.args.first?
    return key.value if call.name == INDEX_METHOD && key.is_a?(Crystal::StringLiteral)

    receiver = call.obj
    return final_name(receiver) if receiver && pass_through?(call)

    call.name
  end
end
