module Ameba::Security::Flow
  # Variable tracking is Ameba's. The names of this engine are kept for its readers.
  alias Frame = AST::Scope
  alias Binding = AST::Variable
  alias Assignment = AST::Assignment

  # Shared by everything without annotations, so it is never changed.
  NO_ANNOTATIONS = Array(Crystal::Annotation).new

  # Numbers the statement of every node once, so that a long list is not searched for each variable.
  class StatementList < Crystal::Visitor
    private getter positions : Hash(UInt64, Int32) { Hash(UInt64, Int32).new }
    @position = 0

    def initialize(@list : Crystal::Expressions)
    end

    def in_order?(first : Crystal::ASTNode, second : Crystal::ASTNode) : Bool
      number_statements if positions.empty?
      earlier, later = positions[first.object_id]?, positions[second.object_id]?
      !earlier.nil? && !later.nil? && earlier < later
    end

    def visit(node : Crystal::ASTNode) : Bool
      positions[node.object_id] = @position
      true
    end

    private def number_statements : Nil
      @list.expressions.each_with_index do |statement, position|
        @position = position
        statement.accept(self)
      end
    end
  end

  # The class or module around a frame, with the annotations before it.
  class TypeDefinition
    getter node : Crystal::ClassDef | Crystal::ModuleDef
    getter annotations : Array(Crystal::Annotation)

    def initialize(@node, @annotations = NO_ANNOTATIONS)
    end
  end
end

# What the engine reads and `AST::Scope` does not have.
module Ameba::AST
  class Assignment
    # The assigned value. `node` is the whole assignment.
    property! value : Crystal::ASTNode

    # An assignment that is one statement of a list always runs before the later ones. `statements` is that list.
    property statements : Security::Flow::StatementList?

    def frame : Scope
      scope
    end

    def replaces?(node : Crystal::ASTNode) : Bool
      statements.try(&.in_order?(value, node)) || false
    end
  end

  class Variable
    enum Kind
      Local
      Parameter
      BlockParameter
    end

    # The last block parameter of these methods is a number, so it has no call it comes from.
    INDEX_METHODS = %w[each_with_index map_with_index map_with_index!]

    getter kind : Kind do
      if scope.arguments.none?(&.variable.same?(self))
        Kind::Local
      else
        scope.block? ? Kind::BlockParameter : Kind::Parameter
      end
    end

    private getter answers : Hash(UInt64, {Int32, Int32?}) { Hash(UInt64, {Int32, Int32?}).new }

    def frame : Scope
      scope
    end

    # The call whose block declares the variable.
    def owner : Crystal::Call?
      block = scope.node.as?(Crystal::Block)
      call = block.try(&.call)
      return unless block && call

      call unless block.args.size > 1 && call.name.in?(INDEX_METHODS) && block.args.last.name == name
    end

    def values : Array(Crystal::ASTNode)
      assignments.map(&.value)
    end

    def overwritten_before?(node : Crystal::ASTNode) : Bool
      !first_after_overwrite(node).nil?
    end

    # The first assignment that `node` can still read. It can read the later ones too, in the next round of a loop.
    def first_readable(node : Crystal::ASTNode) : Int32
      return 0 if assignments.size < 2

      first_after_overwrite(node) || 0
    end

    # A block may run after the overwrite, so an overwrite outside of it does not replace what it assigns.
    def first_kept_by(overwrite : Int32) : Int32
      scope = assignments[overwrite].scope
      (0...overwrite).find { |index| !scope.within?(assignments[index].scope) } || overwrite
    end

    # Assignments are only added, so the next question about a node looks at the new ones.
    private def first_after_overwrite(node : Crystal::ASTNode) : Int32?
      checked, first = answers[node.object_id]? || {0, nil}
      overwrite = (checked...assignments.size).reverse_each.find { |index| assignments[index].replaces?(node) }
      first = first_kept_by(overwrite) if overwrite
      answers[node.object_id] = {assignments.size, first}
      first
    end
  end

  class Scope
    # The nodes around the visited one, inside this scope.
    getter enclosing = Array(Crystal::ASTNode).new
    property annotations : Array(Crystal::Annotation) = Security::Flow::NO_ANNOTATIONS
    setter type_definition : Security::Flow::TypeDefinition?
    setter constants : Security::Flow::ConstantTable?

    def self.parameter_names(block : Crystal::Block) : Array(String)
      Util.all_block_args(block).map(&.name)
    end

    def type_definition : Security::Flow::TypeDefinition?
      @type_definition || outer_scope.try(&.type_definition)
    end

    def constants : Security::Flow::ConstantTable
      @constants || outer_scope.try(&.constants) || Security::Flow::ConstantTable.empty
    end

    def with_type_definition(definition : Security::Flow::TypeDefinition, &) : Nil
      outer = @type_definition
      @type_definition = definition
      yield
      @type_definition = outer
    end

    def child(node : Crystal::ASTNode) : Scope
      Scope.new(node, self)
    end

    # A method does not see the variables around it.
    def parent : Scope?
      outer_scope if inherited?
    end

    def bindings : Array(Variable)
      variables
    end

    def ancestors : Array(Crystal::ASTNode)
      parent.try(&.ancestors.concat(enclosing)) || enclosing.dup
    end

    def root? : Bool
      parent.nil?
    end

    def root : Scope
      parent.try(&.root) || self
    end

    def within?(outer : Scope) : Bool
      same?(outer) || parent.try(&.within?(outer)) || false
    end

    def unit : Scope
      outer = parent
      return self if outer.nil? || (outer.root? && !outer.def?)

      outer.unit
    end

    def lookup(name : String) : Variable?
      find_variable(name)
    end

    def assignments(name : String) : Array(Assignment)
      find_variable(name).try(&.assignments) || Array(Assignment).new
    end

    def declare(name : String) : Variable
      variables.find(&.name.==(name)) || add_variable(Crystal::Var.new(name))
    end

    def assign(name : String, node : Crystal::ASTNode, value : Crystal::ASTNode, statements : Security::Flow::StatementList? = nil) : Variable
      variable = find_variable(name) || declare(name)
      variable.assign(node, self)
      assignment = variable.assignments.last
      assignment.value = value
      assignment.statements = statements
      variable
    end
  end
end
