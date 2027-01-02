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
    protected getter definition_frame : Frame?
    @preceding_annotations = NO_ANNOTATIONS
    @statement_lists = Hash(UInt64, StatementList).new

    def self.walk(ast : Crystal::ASTNode, listener : Listener) : Nil
      new(ast) { |node, frame| listener.on_node(node, frame) }
    end

    # The frame of a method that is walked on its own, with its parameters and all its assignments.
    def self.frame_of(definition : Crystal::Def) : Frame?
      new(definition) { }.definition_frame
    end

    def initialize(@ast : Crystal::ASTNode, &@callback : Callback)
      @frame = Frame.new(@ast, constants: ConstantTable.deferred(@ast))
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
      annotations = NO_ANNOTATIONS
      node.expressions.each do |expression|
        annotations = annotate(expression, annotations)
        expression.accept(self)
        @preceding_annotations = NO_ANNOTATIONS
      end
      false
    end

    private def annotate(expression : Crystal::ASTNode, annotations : Array(Crystal::Annotation)) : Array(Crystal::Annotation)
      return annotations + [expression] if expression.is_a?(Crystal::Annotation)

      @preceding_annotations = annotations if definition?(expression)
      NO_ANNOTATIONS
    end

    private def definition?(expression : Crystal::ASTNode) : Bool
      expression = expression.exp if expression.is_a?(Crystal::VisibilityModifier)
      expression.is_a?(Crystal::Def) || expression.is_a?(Crystal::ClassDef)
    end

    private def enter(node : Crystal::Def) : Bool
      annotations = @preceding_annotations
      @preceding_annotations = NO_ANNOTATIONS
      frame = Frame.new(
        node,
        annotations: annotations,
        type_definition: @frame.type_definition,
        constants: @frame.constants,
      )
      @definition_frame = frame if node.same?(@ast)
      within(frame) do
        declare_parameters(node.args, Binding::Kind::Parameter)
        node.double_splat.try { |arg| declare_parameter(arg, Binding::Kind::Parameter) }
        node.block_arg.try { |arg| declare_parameter(arg, Binding::Kind::Parameter) }
        node.body.accept(self)
      end
      false
    end

    private def enter(node : Crystal::ClassDef) : Bool
      annotations = @preceding_annotations
      @preceding_annotations = NO_ANNOTATIONS
      @frame.with_type_definition(TypeDefinition.new(node, annotations)) { node.body.accept(self) }
      false
    end

    private def enter(node : Crystal::ModuleDef) : Bool
      @frame.with_type_definition(TypeDefinition.new(node)) { node.body.accept(self) }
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
      record_assignment(node.target, node.value, statement_list)
      false
    end

    private def enter(node : Crystal::OpAssign) : Bool
      node.value.accept(self)
      record_assignment(node.target, node.value)
      false
    end

    private def enter(node : Crystal::MultiAssign) : Bool
      node.values.each(&.accept(self))
      paired = node.values.size == node.targets.size
      node.targets.each_with_index do |target, index|
        next record_assignment(target, node.values[index], statement_list) if paired

        node.values.each { |value| record_assignment(target, value) }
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
      within(@frame.child(block, owner)) { block.body.accept(self) }
    end

    private def declare_parameters(args : Array(Crystal::Arg), kind : Binding::Kind) : Nil
      args.each { |arg| declare_parameter(arg, kind) }
    end

    private def declare_parameter(arg : Crystal::Arg, kind : Binding::Kind) : Nil
      @frame.declare(arg.name, kind) unless arg.name.empty?
    end

    private def record_assignment(target : Crystal::ASTNode, value : Crystal::ASTNode, statements : StatementList? = nil) : Nil
      @frame.assign(target.name, value, statements) if target.is_a?(Crystal::Var) || target.is_a?(Crystal::InstanceVar)
    end

    # The last enclosing node is the visited one.
    private def statement_list : StatementList?
      list = @frame.enclosing[-2]?
      return unless list.is_a?(Crystal::Expressions)

      @statement_lists[list.object_id] ||= StatementList.new(list)
    end

    private def within(frame : Frame, &) : Nil
      outer = @frame
      @frame = frame
      yield
      @frame = outer
    end
  end
end
