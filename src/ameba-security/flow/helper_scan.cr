module Ameba::Security::Flow
  class HelperScan
    SELF = "self"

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

    private def visit_inside_method(node : Crystal::ASTNode, frame : Frame, found : Hash(Crystal::Def, HelperDraft)) : Nil
      definition = frame.root.node
      return unless definition.is_a?(Crystal::Def) && (draft = found[definition]?)

      record_call(node, frame, draft)
      return unless @detect

      @sink.call(node, frame).each { |dangerous| record_places(dangerous, frame, draft.method) }
    end

    private def record_call(node : Crystal::ASTNode, frame : Frame, draft : HelperDraft) : Nil
      return unless node.is_a?(Crystal::Call) && draft.method.accepts_arguments?
      return if node.args.empty? && !node.named_args.try(&.present?)

      draft.calls << HelperCall.new(node, frame)
    end

    private def record_places(dangerous : Crystal::ASTNode, frame : Frame, method : HelperMethod) : Nil
      line = dangerous.location.try(&.line_number) || 0
      method.parameter_names.each do |name|
        next if method.places.has_key?(name)

        method.places[name] = HelperPlace.new(@path, line, 1) if @flow.reaches?(name, dangerous, frame)
      end
    end

    private def method_of(definition : Crystal::Def, frame : Frame) : HelperMethod
      type = type_name(frame)
      HelperMethod.new(definition.name, type, @path, class_method?(definition, type, frame), parameters_of(definition), definition.splat_index)
    end

    private def parameters_of(definition : Crystal::Def) : Array(HelperParameter)
      parameters = Array(HelperParameter).new
      definition.args.each_with_index do |arg, index|
        parameters << HelperParameter.new(arg.name, arg.external_name.to_s, index) if @options.trackable?(arg)
      end
      parameters
    end

    private def class_method?(definition : Crystal::Def, type : String?, frame : Frame) : Bool
      receiver = definition.receiver
      case receiver
      when nil           then extends_self?(frame)
      when Crystal::Var  then receiver.name == SELF
      when Crystal::Path then in_type?(type, receiver.names)
      else                    false
      end
    end

    private def in_type?(type : String?, names : Array(String)) : Bool
      segments = type.try(&.split(HelperMethod::TYPE_SEPARATOR))
      !segments.nil? && segments.size >= names.size && segments.last(names.size) == names
    end

    private def extends_self?(frame : Frame) : Bool
      type = frame.ancestors.reverse.find { |node| node.is_a?(Crystal::ClassDef) || node.is_a?(Crystal::ModuleDef) }
      return false unless type.is_a?(Crystal::ClassDef) || type.is_a?(Crystal::ModuleDef)

      body = type.body
      statements = body.is_a?(Crystal::Expressions) ? body.expressions : [body]
      statements.any? { |statement| statement.is_a?(Crystal::Extend) && statement.name.is_a?(Crystal::Self) }
    end

    private def type_name(frame : Frame) : String?
      names = frame.ancestors.flat_map do |node|
        case node
        when Crystal::ClassDef, Crystal::ModuleDef then node.name.names
        else                                            Array(String).new
        end
      end
      names.empty? ? nil : names.join(HelperMethod::TYPE_SEPARATOR)
    end
  end
end
