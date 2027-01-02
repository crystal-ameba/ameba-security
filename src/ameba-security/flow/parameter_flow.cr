module Ameba::Security::Flow
  class ParameterFlow
    def initialize(@sanitizers : CallPatternSet)
    end

    def reaches?(name : String, node : Crystal::ASTNode, scope : AST::Scope) : Bool
      !Tracer.new([ParamSource.new(name)] of TaintSource, @sanitizers).origin(node, scope).nil?
    end
  end
end
