module Ameba::Security::Flow
  class HelperIndex
    alias Sink = (Crystal::Call, Frame) -> Crystal::ASTNode?

    private record Helper, definition : Crystal::Def, parameters : Set(String) do
      def argument_for(call : Crystal::Call) : Crystal::ASTNode?
        definition.args.each_with_index do |arg, index|
          next unless arg.name.in?(parameters)

          argument = positional(call, index) || named(call, arg)
          return argument if argument
        end
      end

      private def positional(call, index) : Crystal::ASTNode?
        splat_index = definition.splat_index
        return if splat_index && index >= splat_index

        call.args[index]?
      end

      private def named(call, arg) : Crystal::ASTNode?
        call.named_args.try(&.find(&.name.== arg.external_name.to_s)).try(&.value)
      end
    end

    @helpers : Hash(String, Array(Helper))?

    def self.empty : HelperIndex
      new(Crystal::Nop.new) { |_call, _frame| nil }
    end

    def initialize(@ast : Crystal::ASTNode, @sanitizers : CallPatternSet = CallPatternSet.new, &@sink : Sink)
    end

    def dangerous_argument(call : Crystal::Call) : Crystal::ASTNode?
      return unless receiverless?(call)

      helpers[call.name]?.try &.each do |helper|
        argument = helper.argument_for(call)
        return argument if argument
      end
    end

    private def receiverless?(call : Crystal::Call) : Bool
      obj = call.obj
      obj.nil? || (obj.is_a?(Crystal::Var) && obj.name == "self")
    end

    private def helpers : Hash(String, Array(Helper))
      @helpers ||= build
    end

    private def build : Hash(String, Array(Helper))
      found = Hash(Crystal::Def, Set(String)).new
      found.compare_by_identity
      Visitor.new(@ast) do |node, frame|
        next unless node.is_a?(Crystal::Call) && (definition = frame.root.node).is_a?(Crystal::Def)
        next unless argument = @sink.call(node, frame)

        reaching_parameters(definition, argument, frame).each do |name|
          (found[definition] ||= Set(String).new) << name
        end
      end

      index = Hash(String, Array(Helper)).new
      found.each do |definition, parameters|
        (index[definition.name] ||= Array(Helper).new) << Helper.new(definition, parameters)
      end
      index
    end

    private def reaching_parameters(definition : Crystal::Def, argument : Crystal::ASTNode, frame : Frame) : Array(String)
      definition.args.map(&.name).select do |name|
        Tracer.new([ParamSource.new(name)] of TaintSource, @sanitizers).origin(argument, frame)
      end
    end
  end
end
