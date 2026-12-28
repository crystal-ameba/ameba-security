module Ameba::Security::Flow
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

  # An assignment that is one statement of a list always runs before the later ones. `statements` is that list.
  record Assignment, value : Crystal::ASTNode, frame : Frame, statements : StatementList? = nil do
    def replaces?(node : Crystal::ASTNode) : Bool
      statements.try(&.in_order?(value, node)) || false
    end
  end

  class Binding
    enum Kind
      Local
      Parameter
      BlockParameter
    end

    getter name : String
    getter kind : Kind
    getter frame : Frame
    getter owner : Crystal::Call?
    getter assignments : Array(Assignment) { Array(Assignment).new(1) }
    private getter answers : Hash(UInt64, {Int32, Int32?}) { Hash(UInt64, {Int32, Int32?}).new }

    def initialize(@name, @kind, @frame, @owner = nil)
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

    # Assignments are only added, so the next question about a node looks at the new ones.
    private def first_after_overwrite(node : Crystal::ASTNode) : Int32?
      checked, first = answers[node.object_id]? || {0, nil}
      overwrite = (checked...assignments.size).reverse_each.find { |index| assignments[index].replaces?(node) }
      first = first_kept_by(overwrite) if overwrite
      answers[node.object_id] = {assignments.size, first}
      first
    end

    # A block may run after the overwrite, so an overwrite outside of it does not replace what it assigns.
    def first_kept_by(overwrite : Int32) : Int32
      scope = assignments[overwrite].frame
      (0...overwrite).find { |index| !scope.within?(assignments[index].frame) } || overwrite
    end
  end

  # The class or module around a frame, with the annotations before it.
  class TypeDefinition
    getter node : Crystal::ClassDef | Crystal::ModuleDef
    getter annotations : Array(Crystal::Annotation)

    def initialize(@node, @annotations = NO_ANNOTATIONS)
    end
  end

  class Frame
    # The last block parameter of these methods is a number, so it is declared without the call it comes from.
    INDEX_METHODS = %w[each_with_index map_with_index map_with_index!]

    getter node : Crystal::ASTNode
    getter parent : Frame?
    getter bindings : Array(Binding) { Array(Binding).new }
    getter enclosing = Array(Crystal::ASTNode).new
    getter annotations : Array(Crystal::Annotation)
    @type_definition : TypeDefinition?
    @constants : ConstantTable?

    def self.parameter_names(block : Crystal::Block) : Array(String)
      unpacks = block.unpacks
      names = Array(String).new
      block.args.each_with_index do |arg, index|
        names << arg.name unless unpacks.try(&.has_key?(index))
      end
      unpacks.try &.each_value(&.accept(UnpackNames.new(names)))
      names
    end

    def initialize(
      @node,
      @parent = nil,
      @annotations = NO_ANNOTATIONS,
      @type_definition = nil,
      @constants = nil,
    )
    end

    def type_definition : TypeDefinition?
      @type_definition || parent.try(&.type_definition)
    end

    def constants : ConstantTable
      @constants || parent.try(&.constants) || ConstantTable.empty
    end

    def with_type_definition(definition : TypeDefinition, &) : Nil
      outer = @type_definition
      @type_definition = definition
      yield
      @type_definition = outer
    end

    def child(node : Crystal::ASTNode) : Frame
      Frame.new(node, self)
    end

    def child(block : Crystal::Block, owner : Crystal::Call) : Frame
      frame = child(block)
      return frame if block.args.empty?

      index = index_name(block, owner)
      Frame.parameter_names(block).each do |name|
        frame.declare(name, Binding::Kind::BlockParameter, name == index ? nil : owner)
      end
      frame
    end

    def ancestors : Array(Crystal::ASTNode)
      parent.try(&.ancestors.concat(enclosing)) || enclosing.dup
    end

    def root? : Bool
      parent.nil?
    end

    def root : Frame
      parent.try(&.root) || self
    end

    def within?(outer : Frame) : Bool
      same?(outer) || parent.try(&.within?(outer)) || false
    end

    def unit : Frame
      outer = parent
      return self if outer.nil? || (outer.root? && !outer.node.is_a?(Crystal::Def))

      outer.unit
    end

    def lookup(name : String) : Binding?
      own(name) || parent.try(&.lookup(name))
    end

    def assignments(name : String) : Array(Assignment)
      lookup(name).try(&.assignments) || Array(Assignment).new
    end

    def declare(name : String, kind : Binding::Kind = :local, owner : Crystal::Call? = nil) : Binding
      own(name) || Binding.new(name, kind, self, owner).tap { |binding| bindings << binding }
    end

    def assign(name : String, value : Crystal::ASTNode, statements : StatementList? = nil) : Binding
      binding = lookup(name) || declare(name)
      binding.assignments << Assignment.new(value, self, statements)
      binding
    end

    # A frame has few names, so they are not indexed.
    private def own(name : String) : Binding?
      @bindings.try(&.find { |binding| binding.name == name })
    end

    private def index_name(block : Crystal::Block, owner : Crystal::Call) : String?
      block.args.last.name if block.args.size > 1 && owner.name.in?(INDEX_METHODS)
    end

    private class UnpackNames < Crystal::Visitor
      def initialize(@names : Array(String))
      end

      def visit(node : Crystal::Var)
        @names << node.name
        false
      end

      def visit(node : Crystal::ASTNode)
        true
      end
    end
  end
end
