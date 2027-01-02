module Ameba::Security::Flow
  CONCATENATION_OPERATOR = "+"
  FORMAT_OPERATOR        = "%"
  FORMAT_FUNCTION        = "sprintf"
  JOIN_METHOD            = "join"

  # Takes the next argument: "%s", "%05.2f".
  FORMAT_FIELD = /%[-+ #\d.]*[a-zA-Z]/

  UNKNOWN_PIECE = "\0"
  # A name can be used several times in the value of the next one, so each level multiplies the pieces.
  MAX_OPENING_DEPTH = 3

  def self.concatenation?(node : Crystal::ASTNode) : Bool
    node.is_a?(Crystal::Call) && node.name == CONCATENATION_OPERATOR && !node.obj.nil? && node.args.size == 1
  end

  def self.formatting?(node : Crystal::ASTNode) : Bool
    return false unless node.is_a?(Crystal::Call)

    case node.name
    when FORMAT_OPERATOR then node.args.size == 1 && node.obj.is_a?(Crystal::StringLiteral)
    when FORMAT_FUNCTION then node.obj.nil? && !node.args.empty? && node.args.first.is_a?(Crystal::StringLiteral)
    else                      false
    end
  end

  def self.joining?(node : Crystal::ASTNode) : Bool
    node.is_a?(Crystal::Call) && node.name == JOIN_METHOD && node.args.size <= 1 && node.obj.is_a?(Crystal::ArrayLiteral)
  end

  def self.composed?(node : Crystal::ASTNode) : Bool
    node.is_a?(Crystal::StringInterpolation) || concatenation?(node) || formatting?(node) || joining?(node)
  end

  def self.pieces(node : Crystal::ASTNode) : Array(Crystal::ASTNode)
    case
    when node.is_a?(Crystal::StringInterpolation)
      node.expressions.flat_map { |expression| pieces(expression) }
    when concatenation?(node)
      call = node.as(Crystal::Call)
      pieces(call.obj.as(Crystal::ASTNode)) + pieces(call.args.first)
    when formatting?(node), joining?(node)
      call_pieces(node.as(Crystal::Call))
    else
      [node] of Crystal::ASTNode
    end
  end

  def self.opened_pieces(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32 = 0) : Array({Crystal::ASTNode, AST::Scope})
    return parts(node).flat_map { |part| opened_pieces(part, scope, depth) } if composed?(node)

    value, value_scope = held_value(node, scope)
    return [{node, scope}] if value.same?(node) || depth == MAX_OPENING_DEPTH

    opened_pieces(value, value_scope, depth + 1)
  end

  # The parser splits literal text at escapes, line breaks and nested brackets
  # (not in a heredoc), so "\xE2\x82\xAC" is three literals.
  def self.text(pieces : Array(Crystal::ASTNode)) : String
    pieces.join { |piece| piece.is_a?(Crystal::StringLiteral) ? piece.value : UNKNOWN_PIECE }.scrub
  end

  def self.argument_values(call : Crystal::Call) : Array(Crystal::ASTNode)
    call.args + (call.named_args.try(&.map(&.value)) || Array(Crystal::ASTNode).new)
  end

  private def self.held_value(node : Crystal::ASTNode, scope : AST::Scope) : {Crystal::ASTNode, AST::Scope}
    return {scope.constants.resolve(node), scope} unless node.is_a?(Crystal::Var)

    variable = scope.find_variable(node.name)
    return {node, scope} unless variable && variable.assignments.size == 1
    return {node, scope} unless variable.kind.local? || variable.overwritten_before?(node)

    assignment = variable.assignments.first
    {assignment.value, assignment.scope}
  end

  private def self.parts(node : Crystal::ASTNode) : Array(Crystal::ASTNode)
    return node.expressions if node.is_a?(Crystal::StringInterpolation)

    call = node.as(Crystal::Call)
    case call.name
    when CONCATENATION_OPERATOR then [call.obj.as(Crystal::ASTNode), call.args.first]
    when FORMAT_OPERATOR        then format_parts(call.obj.as(Crystal::StringLiteral), call.args)
    when FORMAT_FUNCTION        then format_parts(call.args.first.as(Crystal::StringLiteral), call.args.skip(1))
    else                             call.obj.as(Crystal::ArrayLiteral).elements + call.args
    end
  end

  private def self.format_parts(format : Crystal::StringLiteral, arguments : Array(Crystal::ASTNode)) : Array(Crystal::ASTNode)
    text = format.value.scrub
    texts, values = text.split(FORMAT_FIELD), arguments.flat_map { |argument| listed_values(argument) }
    placed = texts.size == values.size + 1 && texts.none?(&.includes?(FORMAT_OPERATOR))
    return texts.zip?(values).flat_map { |part, value| [Crystal::StringLiteral.new(part), value].compact } if placed

    # The place of each argument is unknown, so all of them stand together at the first field.
    start, field, rest = text.partition(FORMAT_OPERATOR)
    [Crystal::StringLiteral.new(start), Crystal::TupleLiteral.new(arguments), Crystal::StringLiteral.new(field + rest)] of Crystal::ASTNode
  end

  private def self.listed_values(argument : Crystal::ASTNode) : Array(Crystal::ASTNode)
    argument.is_a?(Crystal::TupleLiteral | Crystal::ArrayLiteral) ? argument.elements : [argument]
  end

  private def self.call_pieces(call : Crystal::Call) : Array(Crystal::ASTNode)
    case call.name
    when FORMAT_OPERATOR then [call.obj.as(Crystal::ASTNode)] + format_arguments(call.args.first)
    when FORMAT_FUNCTION then [call.args.first] + call.args.skip(1).flat_map { |argument| format_arguments(argument) }
    else                      call.obj.as(Crystal::ArrayLiteral).elements.flat_map { |element| pieces(element) } + call.args
    end
  end

  private def self.format_arguments(argument : Crystal::ASTNode) : Array(Crystal::ASTNode)
    case argument
    when Crystal::TupleLiteral, Crystal::ArrayLiteral then argument.elements.flat_map { |element| pieces(element) }
    when Crystal::NamedTupleLiteral                   then argument.entries.map(&.value.as(Crystal::ASTNode))
    when Crystal::HashLiteral                         then argument.entries.map(&.value.as(Crystal::ASTNode))
    else                                                   [argument] of Crystal::ASTNode
    end
  end
end
