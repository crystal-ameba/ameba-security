module Ameba::Security::Flow
  class HelperScope
    SELF = "self"

    @local_counts : Hash(String, Int32)?

    def initialize(
      @project : Project?,
      @local : HelperTable,
      @shared : HelperTable?,
      @local_path : String? = nil,
      @local_ast : Crystal::ASTNode? = nil,
    )
    end

    def reaches(call : Crystal::Call, from : String, below : Int32 = Int32::MAX) : Array(HelperReach)
      candidates(call, from).flat_map(&.reaches(call, below))
    end

    private def candidates(call : Crystal::Call, from : String) : Array(HelperMethod)
      receiver = call.obj
      return in_scope(call.name, from) if receiver.nil? || self_reference?(receiver)
      return Array(HelperMethod).new unless @project

      receiver.is_a?(Crystal::Path) ? class_methods(call.name, receiver) : unique_method(call.name)
    end

    private def in_scope(name : String, from : String) : Array(HelperMethod)
      named(name).select { |method| method.path == from || method.top_level? }
    end

    private def class_methods(name : String, receiver : Crystal::Path) : Array(HelperMethod)
      methods = named(name).select { |method| method.class_method? && method.in_type?(receiver.names) }
      methods.uniq(&.type_name).size > 1 ? Array(HelperMethod).new : methods
    end

    private def unique_method(name : String) : Array(HelperMethod)
      methods = named(name).reject(&.places.empty?)
      methods.empty? || unique_definition?(name) ? methods : Array(HelperMethod).new
    end

    private def unique_definition?(name : String) : Bool
      project = @project
      return false if project.nil? || KnownNames.stdlib?(name) || project.dependency_name?(name)

      project.definition_count(name, except: @local_path) + local_count(name) == 1
    end

    private def local_count(name : String) : Int32
      ast = @local_ast
      return 0 unless ast

      (@local_counts ||= DefinitionCounter.of(ast)).fetch(name, 0)
    end

    private def named(name : String) : Array(HelperMethod)
      @local.named(name) + shared_named(name)
    end

    private def shared_named(name : String) : Array(HelperMethod)
      methods = @shared.try(&.named(name)) || Array(HelperMethod).new
      @local_path ? methods.reject(&.path.== @local_path) : methods
    end

    private def self_reference?(receiver : Crystal::ASTNode) : Bool
      receiver.is_a?(Crystal::Var) && receiver.name == SELF
    end
  end
end
