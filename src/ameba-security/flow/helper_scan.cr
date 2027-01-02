module Ameba::Security::Flow
  class HelperScan
    def initialize(@ast : Crystal::ASTNode, @path : String, sanitizers : CallPatternSet, @options : HelperOptions = HelperOptions.new, @detect : Bool = true, &@sink : HelperIndex::Sink)
      @flow = ParameterFlow.new(sanitizers)
    end

    def drafts : Array(HelperDraft)
      found = Hash(Crystal::Def, HelperDraft).new
      found.compare_by_identity
      Visitor.new(@ast) do |node, frame|
        if node.is_a?(Crystal::Def)
          found[node] = HelperDraft.new(method_of(node, frame))
        else
          visit_inside_method(node, frame, found)
        end
      end
      found.values
    end

    private def visit_inside_method(node : Crystal::ASTNode, frame : AST::Scope, found : Hash(Crystal::Def, HelperDraft)) : Nil
      definition = frame.root.node
      return unless definition.is_a?(Crystal::Def) && (draft = found[definition]?)

      record_call(node, frame, draft)
      return unless @detect

      @sink.call(node, frame).each { |dangerous| record_places(dangerous, frame, draft.method) }
    end

    private def record_call(node : Crystal::ASTNode, frame : AST::Scope, draft : HelperDraft) : Nil
      return unless node.is_a?(Crystal::Call) && draft.method.accepts_arguments?
      return if node.args.empty? && !node.named_args.try(&.present?)

      draft.calls << HelperCall.new(node, frame)
    end

    private def record_places(dangerous : Crystal::ASTNode, frame : AST::Scope, method : HelperMethod) : Nil
      line = dangerous.location.try(&.line_number) || 0
      method.parameter_names.each do |name|
        next if method.places.has_key?(name)

        method.places[name] = HelperPlace.new(@path, line, 1) if @flow.reaches?(name, dangerous, frame)
      end
    end

    private def method_of(definition : Crystal::Def, frame : AST::Scope) : HelperMethod
      owner = MethodOwner.new(frame.ancestors)
      HelperMethod.new(definition.name, owner.type_name, @path, owner.class_method?(definition), parameters_of(definition), definition.splat_index)
    end

    private def parameters_of(definition : Crystal::Def) : Array(HelperParameter)
      parameters = Array(HelperParameter).new
      definition.args.each_with_index do |arg, index|
        parameters << HelperParameter.new(arg.name, arg.external_name.to_s, index) if @options.trackable?(arg)
      end
      parameters
    end
  end
end
