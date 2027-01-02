module Ameba::Security::Flow
  class RequestDeclarations
    PARAM_MACRO  = "param"
    ROUTE_MACROS = %w[get post put patch delete trace match]

    PATH_PARAMETER = /\A(?:\?:|\*:|:)(\w+)\z/
    UNNAMED_GLOB   = "*"
    GLOB_NAME      = "glob"

    PATH_PARAM_ANNOTATION = "Lucky::PathParam"
    ACCESSOR_MACROS       = %w[getter property setter getter? property? getter! property!]
    READER_MACROS         = ACCESSOR_MACROS - %w[setter]
    PREDICATE_MACROS      = %w[getter? property?]
    BANG_MACROS           = %w[getter! property!]
    PREDICATE_SUFFIX      = "?"
    INITIALIZER           = "initialize"

    getter names : Set(String)
    getter instance_types : Hash(String, Crystal::ASTNode)
    getter ancestors : Set(String)
    getter accessors : Hash(String, String)
    getter methods : Hash(String, Crystal::ASTNode?)

    def self.empty : RequestDeclarations
      new(Set(String).new)
    end

    def self.of_module(definition : Crystal::ModuleDef) : RequestDeclarations
      collector = Collector.new(definition.body)
      new(Set(String).new, collector.instance_types, Set(String).new, collector.accessors, collector.methods)
    end

    def self.of(
      definition : Crystal::ClassDef,
      annotations : Array(Crystal::Annotation) = Array(Crystal::Annotation).new,
      constants : ConstantTable = ConstantTable.empty,
    ) : RequestDeclarations
      collector = Collector.new(definition.body)
      names = collector.names - typed_names(annotations, constants)
      ancestors = collector.includes.flat_map { |path| forms(path, constants) }
      definition.superclass.try { |path| ancestors.concat(forms(path, constants)) }
      new(names, collector.instance_types, ancestors.to_set, collector.accessors, collector.methods)
    end

    def self.declared_name(argument : Crystal::ASTNode) : String?
      case argument
      when Crystal::TypeDeclaration then declared_name(argument.var)
      when Crystal::Assign          then declared_name(argument.target)
      when Crystal::Var             then argument.name
      when Crystal::Call            then argument.name if argument.obj.nil? && argument.args.empty?
      end
    end

    # `getter? on` defines `on?`, `getter! user` defines `user` and `user?`.
    def self.reader_names(name : String, macro_name : String) : Array(String)
      case macro_name
      when .in?(PREDICATE_MACROS) then [name + PREDICATE_SUFFIX]
      when .in?(BANG_MACROS)      then [name, name + PREDICATE_SUFFIX]
      else                             [name]
      end
    end

    def initialize(
      @names : Set(String),
      @instance_types : Hash(String, Crystal::ASTNode) = Hash(String, Crystal::ASTNode).new,
      @ancestors : Set(String) = Set(String).new,
      @accessors : Hash(String, String) = Hash(String, String).new,
      @methods : Hash(String, Crystal::ASTNode?) = Hash(String, Crystal::ASTNode?).new,
    )
    end

    def includes?(name : String) : Bool
      names.includes?(name)
    end

    def method?(name : String) : Bool
      methods.has_key?(name)
    end

    def method_type(name : String) : Crystal::ASTNode?
      methods[name]?
    end

    def accessor_variable(name : String) : String?
      accessors[name]?
    end

    def descends_from?(types : Array(String)) : Bool
      types.any? { |type| ancestors.includes?(type) }
    end

    private def self.forms(path : Crystal::ASTNode, constants : ConstantTable) : Array(String)
      return Array(String).new unless path.is_a?(Crystal::Path)

      [path.names.join("::"), constants.canonical(path).try(&.join("::"))].compact.uniq!
    end

    private def self.typed_names(annotations : Array(Crystal::Annotation), constants : ConstantTable) : Set(String)
      names = Set(String).new
      annotations.each do |marker|
        next unless constants.named?(marker.path, PATH_PARAM_ANNOTATION)

        marker.named_args.try(&.each { |argument| names << argument.name if RequestTypes.scalar?(argument.value) })
      end
      names
    end

    private class Collector
      getter names = Set(String).new
      getter includes = Array(Crystal::ASTNode).new
      getter instance_types = Hash(String, Crystal::ASTNode).new
      getter accessors = Hash(String, String).new
      getter methods = Hash(String, Crystal::ASTNode?).new

      def initialize(body : Crystal::ASTNode)
        Flow.statements(body).each { |statement| collect(statement) }
      end

      private def collect(statement : Crystal::ASTNode) : Nil
        case statement
        when Crystal::Include            then includes << statement.name
        when Crystal::TypeDeclaration    then collect_declaration(statement)
        when Crystal::Def                then collect_definition(statement)
        when Crystal::VisibilityModifier then collect(statement.exp)
        when Crystal::Call               then collect_call(statement)
        end
      end

      private def collect_definition(definition : Crystal::Def) : Nil
        methods[definition.name] = definition.return_type
        collect_initializer(definition)
      end

      private def collect_call(statement : Crystal::Call) : Nil
        return unless statement.obj.nil?

        if statement.name == PARAM_MACRO
          collect_parameter(statement)
        elsif statement.name.in?(ROUTE_MACROS)
          collect_paths(statement)
        elsif statement.name.in?(ACCESSOR_MACROS)
          statement.args.each do |argument|
            collect_declaration(argument, accessor: true)
            collect_accessor(argument, statement.name)
          end
        end
      end

      private def collect_accessor(argument : Crystal::ASTNode, macro_name : String) : Nil
        return unless macro_name.in?(READER_MACROS)

        name = RequestDeclarations.declared_name(argument)
        return unless name

        RequestDeclarations.reader_names(name, macro_name).each { |reader| accessors[reader] = "@#{name}" }
      end

      private def collect_declaration(statement : Crystal::ASTNode, accessor : Bool = false) : Nil
        return unless statement.is_a?(Crystal::TypeDeclaration)

        variable = statement.var
        case
        when variable.is_a?(Crystal::InstanceVar)     then instance_types[variable.name] = statement.declared_type
        when variable.is_a?(Crystal::Var) && accessor then instance_types["@#{variable.name}"] = statement.declared_type
        end
      end

      private def collect_initializer(definition : Crystal::Def) : Nil
        return unless definition.name == INITIALIZER

        assigned = assigned_instance_variables(definition.body)
        definition.args.each do |argument|
          restriction = argument.restriction
          instance_types["@#{argument.name}"] = restriction if restriction && assigned.includes?(argument.name)
        end
      end

      private def assigned_instance_variables(body : Crystal::ASTNode) : Set(String)
        Flow.statements(body).compact_map { |statement| assigned_variable(statement) }.to_set
      end

      private def assigned_variable(statement : Crystal::ASTNode) : String?
        return unless statement.is_a?(Crystal::Assign)

        target = statement.target
        value = statement.value
        return unless target.is_a?(Crystal::InstanceVar) && value.is_a?(Crystal::Var)

        value.name if target.name == "@#{value.name}"
      end

      private def collect_parameter(call : Crystal::Call) : Nil
        declaration = call.args.first?
        return unless declaration.is_a?(Crystal::TypeDeclaration)

        variable = declaration.var
        return unless variable.is_a?(Crystal::Var) && RequestTypes.text?(declaration.declared_type)

        names << variable.name
      end

      private def collect_paths(call : Crystal::Call) : Nil
        call.args.each do |argument|
          next unless argument.is_a?(Crystal::StringLiteral)

          argument.value.split('/') { |segment| collect_segment(segment) }
        end
      end

      private def collect_segment(segment : String) : Nil
        return names << GLOB_NAME if segment == UNNAMED_GLOB

        match = PATH_PARAMETER.match(segment.scrub)
        names << match[1] if match
      end
    end
  end

  class TypeDefinition
    @request_declarations : RequestDeclarations?

    def request_declarations(constants : ConstantTable) : RequestDeclarations
      @request_declarations ||= case node = @node
                                when Crystal::ClassDef  then RequestDeclarations.of(node, annotations, constants)
                                when Crystal::ModuleDef then RequestDeclarations.of_module(node)
                                else                         RequestDeclarations.empty
                                end
    end
  end
end

class Ameba::AST::Scope
  def request_declarations : Security::Flow::RequestDeclarations
    type_definition.try(&.request_declarations(constants)) || Security::Flow::RequestDeclarations.empty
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
    call.obj.nil? && call.args.empty? && call.block.nil? && call.block_arg.nil? && !call.named_args.try(&.present?) && find_variable(call.name).nil?
  end
end
