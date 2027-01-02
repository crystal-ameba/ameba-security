module Ameba::Security::Flow
  def self.constant?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
    Constant.new.check(node, scope, 0)
  end

  def self.constant_named?(node : Crystal::ASTNode?, name : String, scope : AST::Scope) : Bool
    scope.constants.named?(node, name)
  end

  private class Constant
    MAX_DEPTH = 32
    LITERALS  = {
      Crystal::StringLiteral, Crystal::NumberLiteral, Crystal::CharLiteral,
      Crystal::BoolLiteral, Crystal::NilLiteral, Crystal::SymbolLiteral,
      Crystal::Path, Crystal::Nop,
    }

    @visited = Set(AST::Variable).new

    def check(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32) : Bool
      return false if depth > MAX_DEPTH

      case node
      when Crystal::Var then local?(node, scope, depth)
      when Crystal::Call
        Flow.concatenation?(node) && all?([node.obj.as(Crystal::ASTNode), node.args.first], scope, depth)
      else
        LITERALS.any? { |type| type === node } || composite(node, scope, depth)
      end
    end

    private def composite(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32) : Bool
      parts = parts(node)
      !parts.nil? && all?(parts, scope, depth)
    end

    private def parts(node : Crystal::ASTNode) : Array(Crystal::ASTNode)?
      case node
      when Crystal::StringInterpolation                 then node.expressions
      when Crystal::ArrayLiteral, Crystal::TupleLiteral then node.elements
      when Crystal::If, Crystal::Unless                 then [node.then, node.else] of Crystal::ASTNode
      when Crystal::Or, Crystal::And                    then [node.left, node.right] of Crystal::ASTNode
      when Crystal::Assign                              then [node.value] of Crystal::ASTNode
      when Crystal::Case                                then node.whens.map(&.body) + [node.else || Crystal::Nop.new] of Crystal::ASTNode
      end
    end

    private def local?(var : Crystal::Var, scope : AST::Scope, depth : Int32) : Bool
      variable = scope.find_variable(var.name)
      return false unless variable && variable.kind.local? && variable.assignments.present?
      return true unless @visited.add?(variable)

      variable.assignments.all? { |assignment| check(assignment.value, assignment.scope, depth + 1) }
    end

    private def all?(nodes : Array(Crystal::ASTNode), scope : AST::Scope, depth : Int32) : Bool
      nodes.all? { |node| check(node, scope, depth + 1) }
    end
  end
end
