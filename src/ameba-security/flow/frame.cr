module Ameba::Security::Flow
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
    getter assignments = Array(Assignment).new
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

  class Frame
    # The last block parameter of these methods is a number, so it is declared without the call it comes from.
    INDEX_METHODS = %w[each_with_index map_with_index map_with_index!]

    getter node : Crystal::ASTNode
    getter parent : Frame?
    getter helpers : HelperIndex
    getter bindings = Hash(String, Binding).new
    getter enclosing = Array(Crystal::ASTNode).new
    getter annotations : Array(Crystal::Annotation)
    @request_declarations : RequestDeclarations?
    @constants : ConstantTable?
    @declarations : Declarations?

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
      helpers : HelperIndex? = nil,
      @annotations = Array(Crystal::Annotation).new,
      @request_declarations = nil,
      @constants = nil,
      @declarations = nil,
    )
      @helpers = helpers || parent.try(&.helpers) || HelperIndex.empty
    end

    def request_declarations : RequestDeclarations
      @request_declarations || parent.try(&.request_declarations) || RequestDeclarations.empty
    end

    def accessor_variable(call : Crystal::Call) : String?
      request_declarations.accessor_variable(call.name) if own_call?(call)
    end

    def own_method?(call : Crystal::Call) : Bool
      own_call?(call) && request_declarations.method?(call.name)
    end

    def own_member?(call : Crystal::Call) : Bool
      !accessor_variable(call).nil? || own_method?(call)
    end

    private def own_call?(call : Crystal::Call) : Bool
      call.obj.nil? && call.args.empty? && call.block.nil? && call.block_arg.nil? && !call.named_args.try(&.present?) && lookup(call.name).nil?
    end

    def constants : ConstantTable
      @constants || parent.try(&.constants) || ConstantTable.empty
    end

    def declarations : Declarations
      @declarations || parent.try(&.declarations) || Declarations.empty
    end

    def with_request_declarations(declarations : RequestDeclarations, &) : Nil
      outer = @request_declarations
      @request_declarations = declarations
      yield
      @request_declarations = outer
    end

    def child(node : Crystal::ASTNode) : Frame
      Frame.new(node, self)
    end

    def child(block : Crystal::Block, owner : Crystal::Call) : Frame
      frame = child(block)
      index = index_name(block, owner)
      Frame.parameter_names(block).each do |name|
        frame.declare(name, Binding::Kind::BlockParameter, name == index ? nil : owner)
      end
      frame
    end

    def ancestors : Array(Crystal::ASTNode)
      (parent.try(&.ancestors) || Array(Crystal::ASTNode).new) + enclosing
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
      bindings[name]? || parent.try(&.lookup(name))
    end

    def assignments(name : String) : Array(Assignment)
      lookup(name).try(&.assignments) || Array(Assignment).new
    end

    def declare(name : String, kind : Binding::Kind = :local, owner : Crystal::Call? = nil) : Binding
      bindings[name] ||= Binding.new(name, kind, self, owner)
    end

    def assign(name : String, value : Crystal::ASTNode, statements : StatementList? = nil) : Binding
      binding = lookup(name) || declare(name)
      binding.assignments << Assignment.new(value, self, statements)
      binding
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
