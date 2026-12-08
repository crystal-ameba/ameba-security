module Ameba::Security::Flow
  class NodeFinder < Crystal::Visitor
    getter? found = false

    def self.found_in?(ast : Crystal::ASTNode, &test : Crystal::ASTNode -> Bool) : Bool
      finder = new(test)
      ast.accept(finder)
      finder.found?
    end

    def initialize(@test : Crystal::ASTNode -> Bool)
    end

    def visit(node : Crystal::ASTNode) : Bool
      @found ||= @test.call(node)
      !@found
    end
  end
end
