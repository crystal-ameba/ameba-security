module Ameba::Security::Flow
  class RequestDeclarations
    PARAM_MACRO  = "param"
    ROUTE_MACROS = %w[get post put patch delete trace match]

    PATH_PARAMETER = /\A(?:\?:|\*:|:)(\w+)\z/
    UNNAMED_GLOB   = "*"
    GLOB_NAME      = "glob"

    getter names : Set(String)

    def self.empty : RequestDeclarations
      new(Set(String).new)
    end

    def self.of(definition : Crystal::ClassDef) : RequestDeclarations
      new(Collector.new(definition.body).names)
    end

    def initialize(@names : Set(String))
    end

    def includes?(name : String) : Bool
      names.includes?(name)
    end

    private class Collector
      getter names = Set(String).new

      def initialize(body : Crystal::ASTNode)
        statements = body.is_a?(Crystal::Expressions) ? body.expressions : [body]
        statements.each { |statement| collect(statement) }
      end

      private def collect(statement : Crystal::ASTNode) : Nil
        return unless statement.is_a?(Crystal::Call) && statement.obj.nil?

        if statement.name == PARAM_MACRO
          collect_parameter(statement)
        elsif statement.name.in?(ROUTE_MACROS)
          collect_paths(statement)
        end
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
