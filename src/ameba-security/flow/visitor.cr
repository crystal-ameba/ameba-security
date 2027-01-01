module Ameba::Security::Flow
  module Listener
    def on_node(node : Crystal::ASTNode, frame : Frame) : Nil
    end
  end

  # Calls back for every node of `NODES` with the scope as `AST::ScopeBuilding` has built it so far.
  class Visitor < Crystal::Visitor
    include AST::ScopeBuilding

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

    protected getter definition_frame : Frame?
    @preceding_annotations = NO_ANNOTATIONS
    @enclosing : Array(Crystal::ASTNode)

    def self.walk(ast : Crystal::ASTNode, listener : Listener) : Nil
      new(ast) { |node, frame| listener.on_node(node, frame) }
    end

    # The frame of a method that is walked on its own, with its parameters and all its assignments.
    def self.frame_of(definition : Crystal::Def) : Frame?
      new(definition) { }.definition_frame
    end

    def initialize(@ast : Crystal::ASTNode, &@callback : Callback)
      @walk = Walk.new(ConstantTable.deferred(@ast))
      @enclosing = @walk.enclosing
      @current_scope = Frame.new(@ast)
      @current_scope.walk = @walk
      @current_scope.enclosing_to = Walk::OPEN
      @ast.accept(self)
      @current_scope.enclosing_to = 0
    end

    def frame : Frame
      @current_scope
    end

    def visit(node : Crystal::ASTNode) : Bool
      @enclosing << node
      MACRO_NODES.none? { |type| type === node }
    end

    def end_visit(node : Crystal::ASTNode) : Nil
      @enclosing.pop?
    end

    {% for name in %w[StringInterpolation Or And If Unless Case] %}
      def visit(node : Crystal::{{ name.id }}) : Bool
        @callback.call(node, @current_scope)
        @enclosing << node
        true
      end
    {% end %}

    # As in `ScopeBuilding`, a new variable is declared inside an assignment. A read of a known one is not
    # recorded: nothing here uses the references.
    def visit(node : Crystal::Var) : Bool
      @enclosing << node
      @current_scope.add_variable(node) if @current_assign && @current_scope.find_variable(node.name).nil?
      true
    end

    def visit(node : Crystal::Rescue) : Bool
      @enclosing << node
      node.name.try { |name| @current_scope.declare(name) }
      true
    end

    def visit(node : Crystal::Call) : Bool
      @callback.call(node, @current_scope)
      @enclosing << node
      node.obj.try(&.accept(self))
      node.args.each { |argument| visit_argument(argument) }
      node.named_args.try(&.each(&.accept(self)))
      node.block_arg.try(&.accept(self))
      node.block.try { |block| within(@current_scope.child(block)) { block.body.accept(self) } }
      false
    end

    def visit(node : Crystal::Expressions) : Bool
      @enclosing << node
      annotations = NO_ANNOTATIONS
      node.expressions.each do |expression|
        annotations = annotate(expression, annotations)
        expression.accept(self)
        @preceding_annotations = NO_ANNOTATIONS
      end
      false
    end

    def visit(node : Crystal::Def) : Bool
      @callback.call(node, @current_scope)
      @enclosing << node
      frame = @current_scope.child(node)
      frame.type_definition = @current_scope.type_definition
      @walk.annotate(node, @preceding_annotations)
      @preceding_annotations = NO_ANNOTATIONS
      @definition_frame = frame if node.same?(@ast)
      within(frame) { node.body.accept(self) }
      false
    end

    def visit(node : Crystal::ClassDef) : Bool
      @enclosing << node
      annotations = @preceding_annotations
      @preceding_annotations = NO_ANNOTATIONS
      @current_scope.with_type_definition(TypeDefinition.new(node, annotations)) { node.body.accept(self) }
      false
    end

    def visit(node : Crystal::ModuleDef) : Bool
      @enclosing << node
      @current_scope.with_type_definition(TypeDefinition.new(node)) { node.body.accept(self) }
      false
    end

    def visit(node : Crystal::ProcLiteral) : Bool
      @enclosing << node
      within(@current_scope.child(node)) { node.def.body.accept(self) }
      false
    end

    # The value is visited first: it cannot read the variable it declares. Of the targets only
    # the variables are visited: a call there is written to, not read.
    def visit(node : Crystal::Assign | Crystal::OpAssign) : Bool
      @callback.call(node, @current_scope)
      @enclosing << node
      super
      node.value.accept(self)
      visit_targets({node.target})
      false
    end

    def visit(node : Crystal::MultiAssign) : Bool
      @enclosing << node
      super
      node.values.each(&.accept(self))
      visit_targets(node.targets)
      false
    end

    def visit(node : Crystal::TypeDeclaration) : Bool
      @enclosing << node
      var = node.var
      @current_scope.declare(var.name) if var.is_a?(Crystal::Var) || var.is_a?(Crystal::InstanceVar)
      node.value.try(&.accept(self))
      false
    end

    def end_visit(node : Crystal::Assign | Crystal::OpAssign | Crystal::MultiAssign) : Nil
      super
      @enclosing.pop?
    end

    def end_visit(node : Crystal::TypeDeclaration) : Nil
      node.value.try { |value| record_assignment(node.var, node, value) }
      @enclosing.pop?
    end

    private def on_scope_enter(node)
    end

    private def on_scope_end(node)
    end

    # Ameba records the assignment node. The engine reads the value, and an instance variable like a local one.
    private def on_assign_end(target, node)
      case node
      when Crystal::Assign   then record_assignment(target, node, node.value, statement_list)
      when Crystal::OpAssign then record_assignment(target, node, node.value)
      when Crystal::MultiAssign
        index = node.targets.index(&.same?(target))
        if index && node.values.size == node.targets.size
          record_assignment(target, node, node.values[index], statement_list)
        else
          node.values.each { |value| record_assignment(target, node, value) }
        end
      end
    end

    private def record_assignment(target : Crystal::ASTNode, node : Crystal::ASTNode, value : Crystal::ASTNode, statements : Crystal::Expressions? = nil) : Nil
      @current_scope.assign(target.name, node, value, statements) if target.is_a?(Crystal::Var) || target.is_a?(Crystal::InstanceVar)
    end

    private def visit_targets(targets : Enumerable(Crystal::ASTNode)) : Nil
      targets.each { |target| target.accept(self) if target.is_a?(Crystal::Var) }
    end

    private def visit_argument(argument : Crystal::ASTNode) : Nil
      return argument.accept(self) unless argument.is_a?(Crystal::TypeDeclaration)

      argument.value.try(&.accept(self))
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

    # The enclosing nodes end with the assignment itself.
    private def statement_list : Crystal::Expressions?
      @current_scope.enclosing[-2]?.as?(Crystal::Expressions)
    end

    private def within(frame : Frame, &) : Nil
      outer = @current_scope
      outer.enclosing_to = frame.enclosing_from = @enclosing.size
      frame.enclosing_to = Walk::OPEN
      @current_scope = frame
      yield
      @current_scope = outer
      frame.enclosing_to = frame.enclosing_from
      outer.enclosing_to = Walk::OPEN
    end
  end
end
