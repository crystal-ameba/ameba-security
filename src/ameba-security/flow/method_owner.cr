module Ameba::Security::Flow
  # The type that holds a method, read from the nodes around the method.
  struct MethodOwner
    SELF = "self"

    def self.self_reference?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::Var) && node.name == SELF
    end

    def initialize(@ancestors : Array(Crystal::ASTNode))
    end

    def type_name : String?
      names = @ancestors.flat_map do |node|
        case node
        when Crystal::ClassDef, Crystal::ModuleDef then node.name.names
        else                                            Array(String).new
        end
      end
      names.empty? ? nil : names.join(HelperMethod::TYPE_SEPARATOR)
    end

    def class_method?(definition : Crystal::Def) : Bool
      receiver = definition.receiver
      case receiver
      when nil           then extends_self?
      when Crystal::Var  then MethodOwner.self_reference?(receiver)
      when Crystal::Path then HelperMethod.type_ends_with?(type_name, receiver.names)
      else                    false
      end
    end

    private def extends_self? : Bool
      type = @ancestors.reverse.find { |node| node.is_a?(Crystal::ClassDef) || node.is_a?(Crystal::ModuleDef) }
      return false unless type.is_a?(Crystal::ClassDef) || type.is_a?(Crystal::ModuleDef)

      Flow.statements(type.body).any? { |statement| statement.is_a?(Crystal::Extend) && statement.name.is_a?(Crystal::Self) }
    end
  end
end
