module Ameba::Security::Flow
  module Listener
    def on_node(node : Crystal::ASTNode, scope : AST::Scope) : Nil
    end
  end

  # Adds to Ameba's visitor what the request tracing reads: the annotations before a method and the type around it.
  class Visitor < AST::ScopedNodeVisitor
    alias Callback = Crystal::ASTNode, AST::Scope ->

    protected getter definition_scope : AST::Scope?
    @preceding_annotations = NO_ANNOTATIONS

    def self.walk(ast : Crystal::ASTNode, listener : Listener) : Nil
      new(ast) { |node, scope| listener.on_node(node, scope) }
    end

    # The scope of a method that is walked on its own, with its parameters and all its assignments.
    def self.scope_of(definition : Crystal::Def) : AST::Scope?
      new(definition) { }.definition_scope
    end

    def initialize(@ast : Crystal::ASTNode, &callback : Callback)
      super(@ast, &callback)
    end

    # Ameba's visitor passes on only the calls.
    def visit_any(node)
      case node
      when Crystal::And, Crystal::Assign, Crystal::Case, Crystal::Def, Crystal::If, Crystal::OpAssign, Crystal::Or, Crystal::StringInterpolation, Crystal::Unless
        @block.call(node, @current_scope)
      end
      super
    end

    def visit(node : Crystal::Expressions) : Bool
      annotations = NO_ANNOTATIONS
      node.expressions.each do |expression|
        annotations = annotate(expression, annotations)
        expression.accept(self)
        @preceding_annotations = NO_ANNOTATIONS
      end
      false
    end

    def visit(node : Crystal::ClassDef) : Bool
      annotations = @preceding_annotations
      @preceding_annotations = NO_ANNOTATIONS
      @current_scope.with_type_definition(TypeDefinition.new(node, annotations)) { node.body.accept(self) }
      false
    end

    def visit(node : Crystal::ModuleDef) : Bool
      @current_scope.with_type_definition(TypeDefinition.new(node)) { node.body.accept(self) }
      false
    end

    private def on_scope_enter(node)
      type_definition = @current_scope.type_definition
      super
      return unless node.is_a?(Crystal::Def)

      @current_scope.type_definition = type_definition
      @current_scope.walk.annotate(node, @preceding_annotations)
      @preceding_annotations = NO_ANNOTATIONS
      @definition_scope = @current_scope if node.same?(@ast)
    end

    # An assignment that is one statement of a list always runs before the later ones.
    private def on_assign_end(target, node)
      super
      return unless node.is_a?(Crystal::Assign) || (node.is_a?(Crystal::MultiAssign) && node.values.size == node.targets.size)
      return unless target.is_a?(Crystal::Var)

      assignment = @current_scope.find_variable(target.name).try(&.assignments.last?)
      assignment.statements = @visited_nodes[-2]?.as?(Crystal::Expressions) if assignment && assignment.node.same?(node)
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
  end
end
