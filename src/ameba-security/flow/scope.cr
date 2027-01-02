module Ameba::Security::Flow
  # Shared by everything without annotations, so it is never changed.
  NO_ANNOTATIONS = Array(Crystal::Annotation).new

  # What the scopes of one walk share.
  class Walk
    getter constants : ConstantTable
    private getter annotations : Hash(UInt64, Array(Crystal::Annotation)) { Hash(UInt64, Array(Crystal::Annotation)).new }

    def initialize(@constants)
    end

    def annotations(node : Crystal::ASTNode) : Array(Crystal::Annotation)
      @annotations.try(&.[node.object_id]?) || NO_ANNOTATIONS
    end

    def annotate(node : Crystal::ASTNode, found : Array(Crystal::Annotation)) : Nil
      annotations[node.object_id] = found unless found.empty?
    end
  end

  # The class or module around a scope, with the annotations before it.
  class TypeDefinition
    getter node : Crystal::ClassDef | Crystal::ModuleDef
    getter annotations : Array(Crystal::Annotation)

    def initialize(@node, @annotations = NO_ANNOTATIONS)
    end
  end
end

# What the engine reads and `AST::Scope` does not have.
module Ameba::AST
  class Variable
    enum Kind
      Local
      Parameter
      BlockParameter
    end

    # The last block parameter of these methods is a number, so it has no call it comes from.
    INDEX_METHODS = %w[each_with_index map_with_index map_with_index!]

    def kind : Kind
      return Kind::Local unless scope.argument?(self)

      scope.block? ? Kind::BlockParameter : Kind::Parameter
    end

    # The call whose block declares the variable.
    def owner : Crystal::Call?
      block = scope.node.as?(Crystal::Block)
      call = block.try(&.call)
      return unless block && call

      call unless block.args.size > 1 && call.name.in?(INDEX_METHODS) && block.args.last.name == name
    end
  end

  class Scope
    protected setter outer_scope : Scope?
    setter type_definition : Security::Flow::TypeDefinition?

    # The top scope of a walk makes it. The other scopes find it there.
    getter walk : Security::Flow::Walk do
      outer_scope.try(&.walk) || Security::Flow::Walk.new(Security::Flow::ConstantTable.deferred(node))
    end

    # The annotations before a method.
    def annotations : Array(Crystal::Annotation)
      walk.annotations(node)
    end

    def argument?(variable : Variable) : Bool
      arguments.any?(&.variable.same?(variable))
    end

    def self.parameter_names(block : Crystal::Block) : Array(String)
      Util.all_block_args(block).map(&.name)
    end

    def type_definition : Security::Flow::TypeDefinition?
      @type_definition || outer_scope.try(&.type_definition)
    end

    def constants : Security::Flow::ConstantTable
      walk.constants
    end

    def with_type_definition(definition : Security::Flow::TypeDefinition, &) : Nil
      outer = @type_definition
      @type_definition = definition
      yield
      @type_definition = outer
    end

    # A scope for following a block. It is not added to `inner_scopes`.
    def child(node : Crystal::ASTNode) : Scope
      scope = Scope.new(node)
      scope.outer_scope = self
      scope
    end

    # A method does not see the variables around it.
    def parent : Scope?
      outer_scope if inherited?
    end

    def ancestors : Array(Crystal::ASTNode)
      root.enclosing_nodes.to_a
    end

    def root? : Bool
      parent.nil?
    end

    def root : Scope
      parent.try(&.root) || self
    end

    def unit : Scope
      outer = parent
      return self if outer.nil? || (outer.root? && !outer.def?)

      outer.unit
    end

    def assignments(name : String) : Array(Assignment)
      find_variable(name).try(&.assignments) || Array(Assignment).new
    end
  end
end
