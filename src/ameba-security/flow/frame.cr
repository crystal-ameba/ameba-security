module Ameba::Security::Flow
  record Assignment, value : Crystal::ASTNode, frame : Frame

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
  end

  class Frame
    getter node : Crystal::ASTNode
    getter parent : Frame?
    getter helpers : HelperIndex
    getter bindings = Hash(String, Binding).new
    getter enclosing = Array(Crystal::ASTNode).new
    getter annotations : Array(Crystal::Annotation)
    @call_names : Set(String)?
    @request_declarations : RequestDeclarations?
    @constants : ConstantTable?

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

    def ancestors : Array(Crystal::ASTNode)
      (parent.try(&.ancestors) || Array(Crystal::ASTNode).new) + enclosing
    end

    def calls?(name : String) : Bool
      call_names.includes?(name)
    end

    def call_names : Set(String)
      @call_names ||= CallNameCollector.new(node).names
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

    def declare(name : String, kind : Binding::Kind = :local, owner : Crystal::Call? = nil) : Binding
      bindings[name] ||= Binding.new(name, kind, self, owner)
    end

    def assign(name : String, value : Crystal::ASTNode) : Binding
      binding = lookup(name) || declare(name)
      binding.assignments << Assignment.new(value, self)
      binding
    end
  end
end

module Ameba::Security::Flow
  private class CallNameCollector < Crystal::Visitor
    getter names = Set(String).new

    def initialize(node : Crystal::ASTNode)
      node.accept(self)
    end

    def visit(node : Crystal::Call)
      names << node.name
      true
    end

    def visit(node : Crystal::ASTNode)
      true
    end
  end
end
