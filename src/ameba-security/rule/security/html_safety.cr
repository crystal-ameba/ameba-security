require "./request_data"

module Ameba::Rule::Security::HtmlSafety
  include RequestData

  macro html_safety_properties(&block)
    properties do
      {{ block.body }}
      escape_helpers ["HTML.escape", "h", "escape_html", "sanitize"] of String, as: Array(String)
      safe_helpers ["render", "rendered", "ecr", "content_for", "yield_content", "embed", "partial", "translate", "t"] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
    end
  end

  URL_SUFFIXES     = %w[_path _url]
  URL_ENCODERS     = %w[URI.encode_path URI.encode_path_segment URI.encode_www_form HTTP::Params.encode]
  PASS_THROUGH     = %w[to_s not_nil! strip downcase upcase underscore gsub sub]
  NUMERIC_NAMES    = %w[id index idx]
  ENCODED_MEMBERS  = %w[query path full_path resource]
  JSON_METHODS     = %w[to_json to_pretty_json]
  ID_SUFFIX        = "_id"
  TOKEN_SUFFIX     = "token"
  PREDICATE_SUFFIX = "?"
  INDEX_METHOD     = "[]"

  abstract def escape_helpers : Array(String)
  abstract def safe_helpers : Array(String)

  @[YAML::Field(ignore: true)]
  @helper_patterns : Flow::CallPatternSet?

  @[YAML::Field(ignore: true)]
  @html_tracer : Flow::Tracer?

  protected def request_data?(expression : Crystal::ASTNode, frame : Flow::Frame) : Bool
    origin = html_tracer.origin(expression, frame)
    !origin.nil? && !final_name(origin).in?(ENCODED_MEMBERS)
  end

  protected def html_safe?(node : Crystal::ASTNode, frame : Flow::Frame, script : Bool = false) : Bool
    html_safe?(node, frame, script, Set(Flow::Binding).new)
  end

  protected def final_name(node : Crystal::ASTNode) : String?
    case node
    when Crystal::Var         then node.name
    when Crystal::InstanceVar then node.name.lchop('@')
    when Crystal::Call        then call_name(node)
    end
  end

  private def html_safe?(node : Crystal::ASTNode, frame : Flow::Frame, script : Bool, visited : Set(Flow::Binding)) : Bool
    return true if neutral_value?(node, frame)

    case node
    when Crystal::Nop         then true
    when Crystal::Expressions then node.expressions.last?.try { |last| html_safe?(last, frame, script, visited) } || false
    when Crystal::If, Crystal::Unless
      html_safe?(node.then, frame, script, visited) && html_safe?(node.else, frame, script, visited)
    when Crystal::Or   then safe_fallback?(node, frame, script, visited)
    when Crystal::Call then safe_call_result?(node, frame, script, visited)
    when Crystal::Var  then safe_variable?(node, frame, script, visited)
    else                    false
    end
  end

  private def safe_fallback?(node : Crystal::Or, frame : Flow::Frame, script : Bool, visited : Set(Flow::Binding)) : Bool
    return false if nilable_value?(node.left, frame)

    html_safe?(node.left, frame, script, visited) && html_safe?(node.right, frame, script, visited)
  end

  private def nilable_value?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
    predicate?(node) && !known_value?(node, frame)
  end

  private def neutral_value?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
    known_value?(node, frame) || predicate?(node)
  end

  private def known_value?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
    return true if helper_call?(node) || Flow.constant?(node, frame) || Flow::Tracer.neutral?(node)

    numeric_name?(node) || constant_lookup?(node, frame) || token_name?(node)
  end

  private def helper_call?(node : Crystal::ASTNode) : Bool
    return false unless node.is_a?(Crystal::Call)

    helper_patterns.matches?(node) || URL_SUFFIXES.any? { |suffix| node.name.ends_with?(suffix) }
  end

  private def safe_call_result?(call : Crystal::Call, frame : Flow::Frame, script : Bool, visited : Set(Flow::Binding)) : Bool
    return true if call.name.in?(JSON_METHODS) && !script

    receiver = call.obj
    return false unless receiver && pass_through?(call)

    call.args.all? { |argument| Flow.constant?(argument, frame) } && html_safe?(receiver, frame, script, visited)
  end

  private def safe_variable?(var : Crystal::Var, frame : Flow::Frame, script : Bool, visited : Set(Flow::Binding)) : Bool
    binding = frame.lookup(var.name)
    return false unless binding && binding.kind.local? && visited.add?(binding)
    return false if binding.assignments.empty?

    binding.assignments.all? { |assignment| html_safe?(assignment.value, assignment.frame, script, visited) }
  end

  private def numeric_name?(node : Crystal::ASTNode) : Bool
    name = final_name(node)
    !name.nil? && (name.in?(NUMERIC_NAMES) || name.ends_with?(ID_SUFFIX))
  end

  private def token_name?(node : Crystal::ASTNode) : Bool
    name = final_name(node)
    !name.nil? && name.ends_with?(TOKEN_SUFFIX)
  end

  private def predicate?(node : Crystal::ASTNode) : Bool
    node.is_a?(Crystal::Call) && node.name.ends_with?(PREDICATE_SUFFIX)
  end

  private def constant_lookup?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
    node.is_a?(Crystal::Call) && node.obj.is_a?(Crystal::Path) && node.args.all? { |argument| Flow.constant?(argument, frame) }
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

  private def html_tracer : Flow::Tracer
    @html_tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource, helper_patterns)
  end

  private def helper_patterns : Flow::CallPatternSet
    @helper_patterns ||= Flow::CallPatternSet.from_config(escape_helpers + safe_helpers, URL_ENCODERS)
  end
end
