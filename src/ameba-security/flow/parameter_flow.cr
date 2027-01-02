module Ameba::Security::Flow
  class ParameterFlow
    def initialize(@sanitizers : CallPatternSet)
    end

    def reaches?(name : String, node : Crystal::ASTNode, frame : AST::Scope) : Bool
      !Tracer.new([ParamSource.new(name)] of TaintSource, @sanitizers).origin(node, frame).nil?
    end
  end
end
