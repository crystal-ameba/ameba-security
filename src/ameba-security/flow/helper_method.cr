module Ameba::Security::Flow
  record HelperParameter, name : String, external_name : String, index : Int32

  class HelperMethod
    TYPE_SEPARATOR = "::"

    getter name : String
    getter type_name : String?
    getter path : String
    getter parameters : Array(HelperParameter)
    getter splat_index : Int32?
    getter places = Hash(String, HelperPlace).new
    @type_segments : Array(String)?

    def self.type_ends_with?(type : String?, names : Array(String)) : Bool
      ends_with?(type.try(&.split(TYPE_SEPARATOR)), names)
    end

    def self.ends_with?(segments : Array(String)?, names : Array(String)) : Bool
      !segments.nil? && segments.size >= names.size && segments.last(names.size) == names
    end

    def initialize(@name, @type_name, @path, @class_method : Bool, @parameters, @splat_index)
      @type_segments = type_name.try(&.split(TYPE_SEPARATOR))
    end

    def parameter_names : Array(String)
      parameters.map(&.name)
    end

    def accepts_arguments? : Bool
      !parameters.empty?
    end

    def class_method? : Bool
      @class_method
    end

    def top_level? : Bool
      type_name.nil?
    end

    def in_type?(names : Array(String)) : Bool
      HelperMethod.ends_with?(@type_segments, names)
    end

    def reaches(call : Crystal::Call, below : Int32) : Array(HelperReach)
      found = Array(HelperReach).new
      parameters.each do |parameter|
        place = places[parameter.name]?
        next unless place && place.depth < below

        argument = positional(call, parameter) || named(call, parameter)
        found << HelperReach.new(argument, name, place.path, place.line, place.depth) if argument
      end
      found
    end

    private def positional(call : Crystal::Call, parameter : HelperParameter) : Crystal::ASTNode?
      splat = splat_index
      return if splat && parameter.index >= splat

      call.args[parameter.index]?
    end

    private def named(call : Crystal::Call, parameter : HelperParameter) : Crystal::ASTNode?
      call.named_args.try(&.find(&.name.== parameter.external_name)).try(&.value)
    end
  end

  class HelperDraft
    getter method : HelperMethod
    getter calls = Array(HelperCall).new

    def initialize(@method)
    end
  end

  class HelperTable
    def self.empty : HelperTable
      new(Array(HelperMethod).new)
    end

    def initialize(methods : Array(HelperMethod))
      @by_name = Hash(String, Array(HelperMethod)).new
      methods.each { |method| (@by_name[method.name] ||= Array(HelperMethod).new) << method }
    end

    def named(name : String) : Array(HelperMethod)
      @by_name[name]? || Array(HelperMethod).new
    end
  end
end
