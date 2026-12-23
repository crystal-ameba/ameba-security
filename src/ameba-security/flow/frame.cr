module Ameba::Security::Flow
  # An assignment that is one statement of a list always runs before the later ones. `statements` is that list.
  record Assignment, value : Crystal::ASTNode, frame : Frame, statements : Crystal::Expressions? = nil do
    def replaces?(node : Crystal::ASTNode) : Bool
      list = statements
      return false if list.nil?

      later = list.expressions.skip_while { |statement| !holds?(statement, value) }.skip(1)
      later.any? { |statement| holds?(statement, node) }
    end

    private def holds?(statement : Crystal::ASTNode, node : Crystal::ASTNode) : Bool
      NodeFinder.found_in?(statement, &.same?(node))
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

    def initialize(@name, @kind, @frame, @owner = nil)
    end

    def values : Array(Crystal::ASTNode)
      assignments.map(&.value)
    end

    def overwritten_before?(node : Crystal::ASTNode) : Bool
      assignments.any?(&.replaces?(node))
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

    def assign(name : String, value : Crystal::ASTNode, statements : Crystal::Expressions? = nil) : Binding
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
