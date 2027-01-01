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

  # What the scopes of one walk share.
  class Walk
    # The end of the enclosing nodes of the scope that is visited.
    OPEN = -1

    getter constants : ConstantTable
    getter enclosing = Array(Crystal::ASTNode).new(32)
    private getter statement_lists : Hash(UInt64, StatementList) { Hash(UInt64, StatementList).new }
    private getter annotations : Hash(UInt64, Array(Crystal::Annotation)) { Hash(UInt64, Array(Crystal::Annotation)).new }
    private getter answers : Hash(UInt64, Hash(UInt64, {Int32, Int32?})) { Hash(UInt64, Hash(UInt64, {Int32, Int32?})).new }

    def initialize(@constants)
    end

    def annotations(node : Crystal::ASTNode) : Array(Crystal::Annotation)
      @annotations.try(&.[node.object_id]?) || NO_ANNOTATIONS
    end

    def annotate(node : Crystal::ASTNode, found : Array(Crystal::Annotation)) : Nil
      annotations[node.object_id] = found unless found.empty?
    end

    # What a variable has answered about the assignments that a node can still read.
    def answers(variable : Binding) : Hash(UInt64, {Int32, Int32?})
      answers.put_if_absent(variable.object_id) { Hash(UInt64, {Int32, Int32?}).new }
    end

    def statement_list(list : Crystal::Expressions) : StatementList
      statement_lists[list.object_id] ||= StatementList.new(list)
    end
  end

  # The nodes around the visited one inside one scope: a part of the stack of the walk.
  struct Enclosing
    include Indexable(Crystal::ASTNode)

    NONE = Array(Crystal::ASTNode).new

    getter size : Int32

    def initialize(@nodes : Array(Crystal::ASTNode) = NONE, @from = 0, @size = 0)
    end

    def unsafe_fetch(index : Int) : Crystal::ASTNode
      @nodes[@from + index]
    end

    def [](range : Range) : Array(Crystal::ASTNode)
      to_a[range]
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
    property statements : Crystal::Expressions?

    def frame : Scope
      scope
    end

    def replaces?(node : Crystal::ASTNode) : Bool
      list = statements
      !list.nil? && scope.statement_list(list).in_order?(value, node)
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

    def kind : Kind
      return Kind::Local unless scope.argument?(self)

      scope.block? ? Kind::BlockParameter : Kind::Parameter
    end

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
      answers = scope.walk.try(&.answers(self)) || Hash(UInt64, {Int32, Int32?}).new
      checked, first = answers[node.object_id]? || {0, nil}
      overwrite = (checked...assignments.size).reverse_each.find { |index| assignments[index].replaces?(node) }
      first = first_kept_by(overwrite) if overwrite
      answers[node.object_id] = {assignments.size, first}
      first
    end
  end

  class Scope
    protected setter outer_scope : Scope?
    property walk : Security::Flow::Walk?
    # Where the enclosing nodes of this scope start and end in the stack of the walk. The end is open while the scope is visited.
    property enclosing_from = 0
    property enclosing_to = 0
    setter type_definition : Security::Flow::TypeDefinition?

    # The nodes around the visited one, inside this scope.
    def enclosing : Security::Flow::Enclosing
      nodes = @walk.try(&.enclosing)
      return Security::Flow::Enclosing.new unless nodes

      to = @enclosing_to == Security::Flow::Walk::OPEN ? nodes.size : @enclosing_to
      Security::Flow::Enclosing.new(nodes, @enclosing_from, to - @enclosing_from)
    end

    # The annotations before a method.
    def annotations : Array(Crystal::Annotation)
      @walk.try(&.annotations(node)) || Security::Flow::NO_ANNOTATIONS
    end

    def statement_list(list : Crystal::Expressions) : Security::Flow::StatementList
      @walk.try(&.statement_list(list)) || Security::Flow::StatementList.new(list)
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
      @walk.try(&.constants) || Security::Flow::ConstantTable.empty
    end

    def with_type_definition(definition : Security::Flow::TypeDefinition, &) : Nil
      outer = @type_definition
      @type_definition = definition
      yield
      @type_definition = outer
    end

    # The child is not added to `inner_scopes`, which nothing here reads.
    def child(node : Crystal::ASTNode) : Scope
      scope = Scope.new(node)
      scope.outer_scope = self
      scope.walk = @walk
      scope
    end

    # A method does not see the variables around it.
    def parent : Scope?
      outer_scope if inherited?
    end

    def bindings : Array(Variable)
      variables
    end

    def ancestors : Array(Crystal::ASTNode)
      parent.try(&.ancestors.concat(enclosing)) || enclosing.to_a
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

    def assign(name : String, node : Crystal::ASTNode, value : Crystal::ASTNode, statements : Crystal::Expressions? = nil) : Variable
      variable = find_variable(name) || declare(name)
      variable.assign(node, self)
      assignment = variable.assignments.last
      assignment.value = value
      assignment.statements = statements
      variable
    end
  end
end
