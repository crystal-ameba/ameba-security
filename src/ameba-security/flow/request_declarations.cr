module Ameba::Security::Flow
  class RequestDeclarations
    PARAM_MACRO  = "param"
    ROUTE_MACROS = %w[get post put patch delete trace match]

    PATH_PARAMETER = /\A(?:\?:|\*:|:)(\w+)\z/
    UNNAMED_GLOB   = "*"
    GLOB_NAME      = "glob"

    PATH_PARAM_ANNOTATION = "Lucky::PathParam"
    ACCESSOR_MACROS       = %w[getter property setter getter? property?]
    INITIALIZER           = "initialize"

    getter names : Set(String)
    getter instance_types : Hash(String, Crystal::ASTNode)
    getter ancestors : Set(String)

    def self.empty : RequestDeclarations
      new(Set(String).new)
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
      new(names, collector.instance_types, ancestors.to_set)
    end

    def initialize(
      @names : Set(String),
      @instance_types : Hash(String, Crystal::ASTNode) = Hash(String, Crystal::ASTNode).new,
      @ancestors : Set(String) = Set(String).new,
    )
    end

    def includes?(name : String) : Bool
      names.includes?(name)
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

      def initialize(body : Crystal::ASTNode)
        statements = body.is_a?(Crystal::Expressions) ? body.expressions : [body]
        statements.each { |statement| collect(statement) }
      end

      private def collect(statement : Crystal::ASTNode) : Nil
        case statement
        when Crystal::Include         then includes << statement.name
        when Crystal::TypeDeclaration then collect_declaration(statement)
        when Crystal::Def             then collect_initializer(statement)
        when Crystal::Call            then collect_call(statement)
        end
      end

      private def collect_call(statement : Crystal::Call) : Nil
        return unless statement.obj.nil?

        if statement.name == PARAM_MACRO
          collect_parameter(statement)
        elsif statement.name.in?(ROUTE_MACROS)
          collect_paths(statement)
        elsif statement.name.in?(ACCESSOR_MACROS)
          statement.args.each { |argument| collect_declaration(argument, accessor: true) }
        end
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
        statements = body.is_a?(Crystal::Expressions) ? body.expressions : [body]
        statements.compact_map { |statement| assigned_variable(statement) }.to_set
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

        match = PATH_PARAMETER.match(segment)
        names << match[1] if match
      end
    end
  end
end
