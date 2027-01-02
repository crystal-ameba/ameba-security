module Ameba::Security::Flow
  # What the project declares, as one file sees it. Rules drop findings because of an answer, so every doubt gives an empty one.
  class Declarations
    REQUEST_NAMES = Set.new(
      RequestSource::REQUEST_MEMBERS + RequestSource::CONTEXT_METHODS + Roots::CONTROLLER_ACCESSORS +
      Roots::PARAMETER_ROOTS + Roots::REQUEST_ROOTS + Roots::CONTEXT_ROOTS + Roots::RESPONSE_ROOTS +
      %w[url json raw_body all_files session]
    )

    @names = Hash(String, NameDeclarations).new
    private getter project : Project? { @find_project.call }
    private getter own_file : FileDeclarations { FileDeclarations.new(@ast, @path) }
    private getter? unchanged : Bool { project.try(&.unchanged?(@path, @text)) || false }

    def self.empty : Declarations
      new(Crystal::Nop.new) { nil }
    end

    def initialize(@ast : Crystal::ASTNode, @path : String = "", @text : String = "", &@find_project : -> Project?)
    end

    # All methods with the name of the call, whatever type they belong to: one of them can be inherited or behind an alias.
    # None when the call reaches no method of the project, or when it has a value as its receiver. A member with the name can
    # come from a macro that writes a method, so it gives none too.
    def methods(call : Crystal::Call, scope : AST::Scope) : Array(DeclaredMethod)
      declared = named(call.name)
      !declared.member? && reached?(call, declared, scope) ? declared.methods : Array(DeclaredMethod).new
    end

    # The declared types of all members with this name.
    def member_types(name : String) : Array(Crystal::ASTNode)
      return Array(Crystal::ASTNode).new if REQUEST_NAMES.includes?(name) || KnownNames.request_value_member?(name)

      named(name).member_types
    end

    private def reached?(call : Crystal::Call, declared : NameDeclarations, scope : AST::Scope) : Bool
      receiver = call.obj
      case
      when receiver.nil? || MethodOwner.self_reference?(receiver) then in_scope?(call, declared, scope.root.node)
      when receiver.is_a?(Crystal::Path)                          then class_method?(call, declared, scope.constants.canonical(receiver) || receiver.names)
      else                                                             false
      end
    end

    private def in_scope?(call : Crystal::Call, declared : NameDeclarations, scope : Crystal::ASTNode) : Bool
      caller = own_file.methods(scope.name).find(&.definition.same?(scope)) if scope.is_a?(Crystal::Def)
      declared.methods.any? { |method| method.accepts?(call) && (method.top_level? || (caller && method.same_owner?(caller))) }
    end

    private def class_method?(call : Crystal::Call, declared : NameDeclarations, names : Array(String)) : Bool
      return false if Tracer::STDLIB_TYPES.includes?(names.join(HelperMethod::TYPE_SEPARATOR))

      declared.class_methods(names).select(&.accepts?(call)).uniq!(&.type_name).size == 1
    end

    # The answer of the project counts for a file as it is on disk. Other text, like that of an editor, gets an answer of its own.
    private def named(name : String) : NameDeclarations
      @names.put_if_absent(name) do
        project = self.project if name.matches?(MethodNames::IDENTIFIER)
        next NameDeclarations.unknown unless project

        unchanged? ? project.declarations(name) : project.declarations(name, own_file)
      end
    end
  end
end
