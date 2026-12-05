module Ameba::Security::Flow
  CONCATENATION_OPERATOR = "+"

  def self.concatenation?(node : Crystal::ASTNode) : Bool
    node.is_a?(Crystal::Call) && node.name == CONCATENATION_OPERATOR && !node.obj.nil? && node.args.size == 1
  end

  def self.composed?(node : Crystal::ASTNode) : Bool
    node.is_a?(Crystal::StringInterpolation) || concatenation?(node)
  end

  def self.pieces(node : Crystal::ASTNode) : Array(Crystal::ASTNode)
    case
    when node.is_a?(Crystal::StringInterpolation)
      node.expressions.flat_map { |expression| pieces(expression) }
    when concatenation?(node)
      call = node.as(Crystal::Call)
      pieces(call.obj.as(Crystal::ASTNode)) + pieces(call.args.first)
    else
      [node] of Crystal::ASTNode
    end
  end
end
