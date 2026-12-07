module Ameba::Security::Flow
  class CandidateFinder < Crystal::Visitor
    def initialize(@test : Proc(Crystal::ASTNode, Bool))
      @found = false
    end

    def found_in?(ast : Crystal::ASTNode) : Bool
      ast.accept(self)
      @found
    end

    def visit(node : Crystal::ASTNode) : Bool
      return false if @found

      @found = @test.call(node)
      !@found
    end
  end
end
