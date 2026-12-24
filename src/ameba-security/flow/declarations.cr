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

    # The methods of the project that the call can run. None for a call on a value, because the type of the value is not known.
    def methods(call : Crystal::Call, frame : Frame) : Array(Crystal::Def)
      declared = named(call.name)
      return Array(Crystal::Def).new if declared.member? && Flow.argument_values(call).empty?

      candidates(call, declared, frame).map(&.definition)
    end

    # The declared types of all members with this name.
    def member_types(name : String) : Array(Crystal::ASTNode)
      return Array(Crystal::ASTNode).new if REQUEST_NAMES.includes?(name) || KnownNames.request_value_member?(name)

      named(name).member_types
    end

    private def candidates(call : Crystal::Call, declared : NameDeclarations, frame : Frame) : Array(DeclaredMethod)
      receiver = call.obj
      case
      when receiver.nil? || MethodOwner.self_reference?(receiver) then methods_in_scope(call, declared, frame.root.node)
      when receiver.is_a?(Crystal::Path)                          then class_methods(call, declared, frame.constants.canonical(receiver) || receiver.names)
      else                                                             Array(DeclaredMethod).new
      end
    end

    # The methods of other types count too, because one of them may be a subclass.
    private def methods_in_scope(call : Crystal::Call, declared : NameDeclarations, scope : Crystal::ASTNode) : Array(DeclaredMethod)
      caller = own_file.methods(scope.name).find(&.definition.same?(scope)) if scope.is_a?(Crystal::Def)
      methods = declared.methods.select(&.accepts?(call))
      reachable = methods.any? { |method| method.top_level? || (caller && method.same_owner?(caller)) }
      reachable ? methods : Array(DeclaredMethod).new
    end

    private def class_methods(call : Crystal::Call, declared : NameDeclarations, names : Array(String)) : Array(DeclaredMethod)
      none = Array(DeclaredMethod).new
      return none if Tracer::STDLIB_TYPES.includes?(names.join(HelperMethod::TYPE_SEPARATOR))

      methods = declared.class_methods(names).select(&.accepts?(call))
      methods.uniq(&.type_name).size == 1 ? methods : none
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
