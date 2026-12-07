module Ameba::Security::Flow
  class DefinitionCounter < Crystal::Visitor
    getter counts = Hash(String, Int32).new(0)

    def self.of(ast : Crystal::ASTNode) : Hash(String, Int32)
      counter = new
      ast.accept(counter)
      counter.counts
    end

    def visit(node : Crystal::Def)
      counts[node.name] += 1
      true
    end

    def visit(node : Crystal::ASTNode)
      true
    end
  end
end
