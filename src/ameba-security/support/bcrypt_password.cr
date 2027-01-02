module Ameba::Security::Support
  # Tells which values are surely objects of `Crypto::Bcrypt::Password` and never the text of a password or a hash.
  module BcryptPassword
    TYPE         = "Crypto::Bcrypt::Password"
    CONSTRUCTORS = Flow::CallPatternSet.new(["#{TYPE}.new", "#{TYPE}.create"])
    NIL_TYPE     = "Nil"
    MAX_DEPTH    = 8

    # A method with one of these can return something else than its last value.
    OTHER_RETURNS = {Crystal::Return, Crystal::MacroIf, Crystal::MacroFor, Crystal::MacroExpression}

    extend self

    def value?(node : Crystal::ASTNode, scope : AST::Scope, declarations : Flow::Declarations, depth : Int32 = 0) : Bool
      return false if depth > MAX_DEPTH

      case node
      when Crystal::Var  then variable?(node, scope, declarations, depth)
      when Crystal::Call then CONSTRUCTORS.matches?(node, scope) || returned?(node, scope, declarations)
      else                    false
      end
    end

    private def variable?(node : Crystal::Var, scope : AST::Scope, declarations : Flow::Declarations, depth : Int32) : Bool
      variable = scope.find_variable(node.name)
      return false unless variable && variable.kind.local? && variable.assignments.present?

      !Flow::NodeFinder.found_in?(variable.scope.node) { |part| other_value?(part, variable, declarations, depth) }
    end

    # Asked for the whole scope, because a loop brings a later value back to an earlier line.
    private def other_value?(node : Crystal::ASTNode, variable : AST::Variable, declarations : Flow::Declarations, depth : Int32) : Bool
      case node
      when Crystal::Assign, Crystal::OpAssign
        variable_named?(node.target, variable.name) && !value?(node.value, variable.scope, declarations, depth + 1)
      when Crystal::MultiAssign     then node.targets.any? { |target| variable_named?(target, variable.name) }
      when Crystal::TypeDeclaration then variable_named?(node.var, variable.name)
      else                               false
      end
    end

    private def variable_named?(node : Crystal::ASTNode, name : String) : Bool
      node = node.exp if node.is_a?(Crystal::Splat)
      node.is_a?(Crystal::Var) && node.name == name
    end

    private def returned?(call : Crystal::Call, scope : AST::Scope, declarations : Flow::Declarations) : Bool
      methods = declarations.methods(call, scope)
      methods.present? && methods.all? { |method| returns?(method.definition) }
    end

    private def returns?(method : Crystal::Def) : Bool
      type = method.return_type
      return type?(type) if type

      last = method.body
      last = last.expressions.last? if last.is_a?(Crystal::Expressions)
      return false unless last && CONSTRUCTORS.matches?(last)

      !Flow::NodeFinder.found_in?(method.body) { |node| OTHER_RETURNS.any? { |other| other === node } }
    end

    private def type?(type : Crystal::ASTNode) : Bool
      members = type.is_a?(Crystal::Union) ? type.types.reject { |member| named?(member, NIL_TYPE) } : [type]
      members.all? { |member| named?(member, TYPE) }
    end

    private def named?(type : Crystal::ASTNode, name : String) : Bool
      type.is_a?(Crystal::Path) && type.names.join("::") == name
    end
  end
end
