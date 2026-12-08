module Ameba::Security::Flow
  module Listener
    def on_node(node : Crystal::ASTNode, frame : Frame) : Nil
    end
  end

  class Visitor < Crystal::Visitor
    NODES = {
      Call,
      StringInterpolation,
      Or,
      And,
      Assign,
      OpAssign,
      Def,
      If,
      Unless,
      Case,
    }

    MACRO_NODES = {
      Crystal::Macro,
      Crystal::MacroExpression,
      Crystal::MacroIf,
      Crystal::MacroFor,
    }

    alias Callback = Crystal::ASTNode, Frame ->

    getter frame : Frame
    @preceding_annotations = Array(Crystal::Annotation).new

    def self.walk(ast : Crystal::ASTNode, listener : Listener, helpers : HelperIndex? = nil) : Nil
      new(ast, helpers) { |node, frame| listener.on_node(node, frame) }
    end

    def initialize(@ast : Crystal::ASTNode, helpers : HelperIndex? = nil, &@callback : Callback)
      @frame = Frame.new(@ast, helpers: helpers, constants: ConstantTable.deferred(@ast))
      @ast.accept(self)
    end

    def visit(node : Crystal::ASTNode) : Bool
      descend(node)
    end

    def end_visit(node : Crystal::ASTNode) : Nil
      @frame.enclosing.pop?
    end

    {% for name in NODES %}
      def visit(node : Crystal::{{ name }}) : Bool
        @callback.call(node, @frame)
        descend(node)
      end
    {% end %}

    private def descend(node : Crystal::ASTNode) : Bool
      @frame.enclosing << node
      return false if MACRO_NODES.any? { |type| type === node }

      enter(node)
    end

    private def enter(node : Crystal::ASTNode) : Bool
      true
    end

    private def enter(node : Crystal::Call) : Bool
      node.obj.try(&.accept(self))
      node.args.each { |argument| visit_argument(argument) }
      node.named_args.try(&.each(&.accept(self)))
      node.block_arg.try(&.accept(self))
      node.block.try { |block| visit_block(block, node) }
      false
    end

    private def visit_argument(argument : Crystal::ASTNode) : Nil
      return argument.accept(self) unless argument.is_a?(Crystal::TypeDeclaration)

      argument.value.try(&.accept(self))
    end

    private def enter(node : Crystal::Expressions) : Bool
      annotations = Array(Crystal::Annotation).new
      node.expressions.each do |expression|
        annotations = annotate(expression, annotations)
        expression.accept(self)
        @preceding_annotations = Array(Crystal::Annotation).new
      end
      false
    end

    private def annotate(expression : Crystal::ASTNode, annotations : Array(Crystal::Annotation)) : Array(Crystal::Annotation)
      return annotations << expression if expression.is_a?(Crystal::Annotation)

      @preceding_annotations = annotations if definition?(expression)
      Array(Crystal::Annotation).new
    end

    private def definition?(expression : Crystal::ASTNode) : Bool
      expression = expression.exp if expression.is_a?(Crystal::VisibilityModifier)
      expression.is_a?(Crystal::Def) || expression.is_a?(Crystal::ClassDef)
    end

    private def enter(node : Crystal::Def) : Bool
      annotations = @preceding_annotations
      @preceding_annotations = Array(Crystal::Annotation).new
      frame = Frame.new(node, helpers: @frame.helpers, annotations: annotations, request_declarations: @frame.request_declarations, constants: @frame.constants)
      within(frame) do
        declare_parameters(node.args, Binding::Kind::Parameter)
        declare_parameters([node.double_splat, node.block_arg].compact, Binding::Kind::Parameter)
        node.body.accept(self)
      end
      false
    end

    private def enter(node : Crystal::ClassDef) : Bool
      annotations = @preceding_annotations
      @preceding_annotations = Array(Crystal::Annotation).new
      declarations = RequestDeclarations.of(node, annotations, @frame.constants)
      @frame.with_request_declarations(declarations) { node.body.accept(self) }
      false
    end

    private def enter(node : Crystal::ModuleDef) : Bool
      @frame.with_request_declarations(RequestDeclarations.of_module(node)) { node.body.accept(self) }
      false
    end

    private def enter(node : Crystal::ProcLiteral) : Bool
      within(@frame.child(node)) do
        declare_parameters(node.def.args, Binding::Kind::BlockParameter)
        node.def.body.accept(self)
      end
      false
    end

    private def enter(node : Crystal::Assign) : Bool
      node.value.accept(self)
      record_assignment(node.target, node.value, method_statement?(node))
      false
    end

    private def enter(node : Crystal::OpAssign) : Bool
      node.value.accept(self)
      record_assignment(node.target, node.value)
      false
    end

    private def enter(node : Crystal::MultiAssign) : Bool
      node.values.each(&.accept(self))
      node.targets.each_with_index do |target, index|
        values = node.values.size == node.targets.size ? [node.values[index]] : node.values
        values.each { |value| record_assignment(target, value) }
      end
      false
    end

    private def enter(node : Crystal::TypeDeclaration) : Bool
      node.value.try(&.accept(self))
      var = node.var
      return false unless var.is_a?(Crystal::Var) || var.is_a?(Crystal::InstanceVar)

      @frame.declare(var.name)
      node.value.try { |value| @frame.assign(var.name, value) }
      false
    end

    private def enter(node : Crystal::Rescue) : Bool
      node.name.try { |name| @frame.declare(name) }
      true
    end

    private def visit_block(block : Crystal::Block, owner : Crystal::Call) : Nil
      within(@frame.child(block)) do
        block_parameter_names(block).each do |name|
          @frame.declare(name, Binding::Kind::BlockParameter, owner)
        end
        block.body.accept(self)
      end
    end

    private def block_parameter_names(block : Crystal::Block) : Array(String)
      unpacks = block.unpacks
      names = Array(String).new
      block.args.each_with_index do |arg, index|
        names << arg.name unless unpacks.try(&.has_key?(index))
      end
      unpacks.try &.each_value(&.accept(UnpackNames.new(names)))
      names
    end

    private def declare_parameters(args : Array(Crystal::Arg), kind : Binding::Kind) : Nil
      args.each do |arg|
        @frame.declare(arg.name, kind) unless arg.name.empty?
      end
    end

    private def record_assignment(target : Crystal::ASTNode, value : Crystal::ASTNode, unconditional : Bool = false) : Nil
      @frame.assign(target.name, value, unconditional) if target.is_a?(Crystal::Var) || target.is_a?(Crystal::InstanceVar)
    end

    private def method_statement?(node : Crystal::ASTNode) : Bool
      definition = @frame.node
      return false unless definition.is_a?(Crystal::Def)

      body = definition.body
      statements = body.is_a?(Crystal::Expressions) ? body.expressions : [body]
      statements.any?(&.same?(node))
    end

    private def within(frame : Frame, &) : Nil
      outer = @frame
      @frame = frame
      yield
      @frame = outer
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
