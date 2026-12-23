module Ameba::Security::Flow
  CONCATENATION_OPERATOR = "+"
  FORMAT_OPERATOR        = "%"
  FORMAT_FUNCTION        = "sprintf"
  JOIN_METHOD            = "join"

  UNKNOWN_PIECE     = "\0"
  MAX_OPENING_DEPTH = 6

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

  def self.opened_pieces(node : Crystal::ASTNode, frame : Frame, depth : Int32 = 0) : Array({Crystal::ASTNode, Frame})
    return [{node, frame}] if depth > MAX_OPENING_DEPTH
    return pieces(node).flat_map { |piece| opened_pieces(piece, frame, depth + 1) } if composed?(node)

    value, value_frame = held_value(node, frame)
    value.same?(node) ? [{node, frame}] : opened_pieces(value, value_frame, depth + 1)
  end

  # The parser splits literal text at escapes, line breaks and nested brackets
  # (not in a heredoc), so "\xE2\x82\xAC" is three literals.
  def self.text(pieces : Array(Crystal::ASTNode)) : String
    pieces.join { |piece| piece.is_a?(Crystal::StringLiteral) ? piece.value : UNKNOWN_PIECE }.scrub
  end

  def self.argument_values(call : Crystal::Call) : Array(Crystal::ASTNode)
    call.args + (call.named_args.try(&.map(&.value)) || Array(Crystal::ASTNode).new)
  end

  private def self.held_value(node : Crystal::ASTNode, frame : Frame) : {Crystal::ASTNode, Frame}
    return {frame.constants.resolve(node), frame} unless node.is_a?(Crystal::Var)

    binding = frame.lookup(node.name)
    return {node, frame} unless binding && binding.assignments.size == 1
    return {node, frame} unless binding.kind.local? || binding.overwritten_before?(node)

    assignment = binding.assignments.first
    {assignment.value, assignment.frame}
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
