module Ameba::Security::Flow
  # What a project declares under one name. All files share it.
  class NameDeclarations
    # A caller checks every method, and that for each file with a call. A longer list counts as unknown.
    MAX_METHODS = 20

    # The types of all members with the name, without repeats, or none when one of them is not known.
    getter member_types : Array(Crystal::ASTNode)
    getter? member : Bool
    getter methods : Array(DeclaredMethod)

    @class_methods = Hash(String, Array(DeclaredMethod)).new

    def self.unknown : NameDeclarations
      new("", Array(FileDeclarations).new, Set(String).new)
    end

    # A name in `own_types` is not that of the standard library: the project has a type like `Billing::Number`.
    def initialize(name : String, files : Array(FileDeclarations), own_types : Set(String))
      members = files.flat_map(&.members(name))
      methods = files.flat_map(&.methods(name))
      @member = members.present?
      @member_types = known_types(members + methods.select(&.required_arguments.zero?).map(&.definition.return_type), own_types)
      @methods = methods.size > MAX_METHODS ? Array(DeclaredMethod).new : methods
      methods.each { |method| add_class_method(method) if method.class_method }
    end

    # The class methods of the types that end with these names: `App::Vault` is also written as `Vault`.
    def class_methods(names : Array(String)) : Array(DeclaredMethod)
      @class_methods[names.join(HelperMethod::TYPE_SEPARATOR)]? || Array(DeclaredMethod).new
    end

    private def known_types(types : Array(Crystal::ASTNode?), own_types : Set(String)) : Array(Crystal::ASTNode)
      known = types.compact.uniq!(&.to_s)
      unknown = types.any?(Nil) || known.any? { |type| own_type?(type, own_types) }
      unknown ? Array(Crystal::ASTNode).new : known
    end

    private def own_type?(type : Crystal::ASTNode, own_types : Set(String)) : Bool
      NodeFinder.found_in?(type) { |node| node.is_a?(Crystal::Path) && node.names.size == 1 && own_types.includes?(node.names.first) }
    end

    private def add_class_method(method : DeclaredMethod) : Nil
      names = method.type_name.to_s.split(HelperMethod::TYPE_SEPARATOR)
      names.each_index do |index|
        (@class_methods[names[index..].join(HelperMethod::TYPE_SEPARATOR)] ||= Array(DeclaredMethod).new) << method
      end
    end
  end
end
