module Ameba::Security::Flow
  class ConstantTable < Crystal::Visitor
    @values = Hash(String, Crystal::ASTNode).new

    def self.of(ast : Crystal::ASTNode) : ConstantTable
      table = new
      ast.accept(table)
      table
    end

    def resolve(node : Crystal::ASTNode) : Crystal::ASTNode
      return node unless node.is_a?(Crystal::Path)

      @values[node.names.last]? || node
    end

    def visit(node : Crystal::Assign)
      target = node.target
      @values[target.names.last] = node.value if target.is_a?(Crystal::Path)
      true
    end

    def visit(node : Crystal::ASTNode)
      true
    end
  end
end
