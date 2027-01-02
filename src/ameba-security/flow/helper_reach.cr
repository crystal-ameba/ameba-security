module Ameba::Security::Flow
  record HelperPlace, path : String, line : Int32, depth : Int32

  record HelperReach, argument : Crystal::ASTNode, method_name : String, path : String, line : Int32, depth : Int32 do
    def through : String
      "(through `#{method_name}`, #{path}:#{line})"
    end
  end

  record HelperCall, node : Crystal::Call, frame : AST::Scope
end
