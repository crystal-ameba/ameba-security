module Ameba::Security::Flow
  record DeclaredMethod, definition : Crystal::Def, type_name : String?, class_method : Bool do
    def top_level? : Bool
      type_name.nil?
    end

    def same_owner?(other : DeclaredMethod) : Bool
      type_name == other.type_name && class_method == other.class_method
    end

    def accepts?(call : Crystal::Call) : Bool
      return false if definition.abstract?
      return true if call.args.any?(Crystal::Splat | Crystal::DoubleSplat)

      given = Flow.argument_values(call).size
      given >= required_arguments && (given <= definition.args.size || !definition.splat_index.nil? || !definition.double_splat.nil?)
    end

    def required_arguments : Int32
      definition.args.each_with_index.count { |arg, index| arg.default_value.nil? && index != definition.splat_index }
    end
  end

  # The methods and members that one file declares.
  class FileDeclarations < Crystal::Visitor
    CLASS_PREFIX = "class_"
    RECORD_MACRO = "record"
    WORD         = /\w+/
    UNION        = "|"

    # Names of macros like `string :title`, and symbols like `field :title, :string`.
    TEXT_TYPES = %w[string str text varchar char json jsonb xml blob binary bytes any]

    SCALAR_TYPE = /\b(?:class|struct|module|enum|alias|record)[ \t(]+(?:\w+::)*(?:#{RequestTypes::SCALARS.join('|')})\b/

    getter path : String

    # The types of this file that are not those of the standard library, whatever their name is.
    getter own_types = Set(String).new

    @methods = Hash(String, Array(DeclaredMethod)).new
    @members = Hash(String, Array(Crystal::ASTNode?)).new
    @macro_words = Set(String).new
    @types = Array(Crystal::ASTNode).new
    @variable_types = Array(Hash(String, Crystal::ASTNode)).new
    @constants = Array(Crystal::ASTNode).new
    @macro_loop = false
    @blocks = 0

    def initialize(ast : Crystal::ASTNode, @path : String)
      ast.accept(self)
      @constants.each { |value| add_names_in(value) } if @macro_loop
    end

    def methods(name : String) : Array(DeclaredMethod)
      @methods[name]? || Array(DeclaredMethod).new
    end

    # The types of the accessors, record fields and declarations like `column name : String`. Nil stands for an unknown type.
    def members(name : String) : Array(Crystal::ASTNode?)
      @members[name]? || Array(Crystal::ASTNode?).new
    end

    def declares?(name : String) : Bool
      @methods.has_key?(name) || @members.has_key?(name)
    end

    # True when a macro has the name, or a word like it in its text.
    def in_macro?(name : String) : Bool
      @macro_words.includes?(name.sub(MethodNames::MARK_SUFFIX, ""))
    end

    def visit(node : Crystal::ClassDef | Crystal::ModuleDef) : Bool
      add_own_type(node.name) unless opened_again?(node)
      @types << node
      @variable_types << variable_types(node.body)
      true
    end

    def end_visit(node : Crystal::ClassDef | Crystal::ModuleDef) : Nil
      @types.pop
      @variable_types.pop
    end

    def visit(node : Crystal::EnumDef | Crystal::Alias) : Bool
      add_own_type(node.name)
      true
    end

    def visit(node : Crystal::LibDef) : Bool
      false
    end

    def visit(node : Crystal::Def) : Bool
      owner = MethodOwner.new(@types)
      method = DeclaredMethod.new(node, owner.type_name, owner.class_method?(node))
      (@methods[node.name] ||= Array(DeclaredMethod).new) << method
      false
    end

    def visit(node : Crystal::Macro) : Bool
      @macro_words << node.name.sub(MethodNames::MARK_SUFFIX, "")
      true
    end

    def visit(node : Crystal::MacroLiteral) : Bool
      node.value.scrub.scan(WORD) { |match| @macro_words << match[0] }
      false
    end

    # `{% for name in %w[title size] %}` may declare a member for each name. The list can be a constant too.
    def visit(node : Crystal::MacroFor) : Bool
      @macro_loop = true
      add_names_in(node.exp)
      true
    end

    def visit(node : Crystal::Assign) : Bool
      @constants << node.value if node.target.is_a?(Crystal::Path)
      true
    end

    def visit(node : Crystal::Block) : Bool
      @blocks += 1
      true
    end

    def end_visit(node : Crystal::Block) : Nil
      @blocks -= 1
    end

    # `{title: String}` may be a list of members wherever it stands, like `define(title: String)`.
    def visit(node : Crystal::NamedTupleLiteral) : Bool
      node.entries.each { |entry| add_member(entry.key, nil) if type?(entry.value) }
      add_names_beside_type(node.entries.map(&.value))
      true
    end

    def visit(node : Crystal::TupleLiteral) : Bool
      add_names_beside_type(node.elements)
      true
    end

    def visit(node : Crystal::HashLiteral) : Bool
      node.entries.each { |entry| add_name(entry.key) if type?(entry.value) }
      true
    end

    def visit(node : Crystal::NamedArgument) : Bool
      add_member(node.name, nil) if type?(node.value)
      true
    end

    def visit(node : Crystal::Call) : Bool
      macro_name = node.name.lchop(CLASS_PREFIX)
      arguments = node.args.flat_map { |argument| elements(argument) }
      add_own_type(arguments.first?) if macro_name == RECORD_MACRO
      case
      when macro_name.in?(RequestDeclarations::READER_MACROS) then arguments.each { |argument| add_accessor(argument, node.name) }
      when macro_name == RECORD_MACRO                         then arguments.skip(1).each { |argument| add_field(argument) }
      else                                                         arguments.each { |argument| add_field(argument) if field?(argument, node) }
      end
      add_member(node.name, nil) if @blocks > 0 && typed?(node)
      add_names_beside_type(values(node))
      if declaring?(node)
        node.named_args.try(&.each { |argument| add_member(argument.name, nil) })
        arguments.each { |argument| add_name(argument) }
      end
      true
    end

    def visit(node : Crystal::ASTNode) : Bool
      true
    end

    # `struct Time` at the top level changes the type of the standard library.
    private def opened_again?(node : Crystal::ClassDef | Crystal::ModuleDef) : Bool
      @types.empty? && node.name.names.size == 1 && node.is_a?(Crystal::ClassDef) && node.struct?
    end

    private def add_own_type(name : Crystal::ASTNode?) : Nil
      @own_types << name.names.last if name.is_a?(Crystal::Path)
    end

    # Any macro may declare members in the body of a type. Elsewhere it is one of the same file, gets a type or has the name
    # of one: `model User, name`, `field :name, String`, `string :name`.
    private def declaring?(call : Crystal::Call) : Bool
      @types.present? || in_macro?(call.name) || typed?(call) || TEXT_TYPES.includes?(call.name.sub(MethodNames::MARK_SUFFIX, ""))
    end

    private def typed?(call : Crystal::Call) : Bool
      values(call).any? { |value| type?(value) }
    end

    private def values(call : Crystal::Call) : Array(Crystal::ASTNode)
      call.args + (call.named_args.try(&.map(&.value)) || Array(Crystal::ASTNode).new)
    end

    # `String`, `Array(String)`, `String | Nil`, `{String, Nil}`, `:string` and `{type: String}`.
    private def type?(node : Crystal::ASTNode) : Bool
      case node
      when Crystal::Path, Crystal::Generic then true
      when Crystal::SymbolLiteral          then TEXT_TYPES.includes?(node.value)
      when Crystal::NamedTupleLiteral      then node.entries.any? { |entry| type?(entry.value) }
      when Crystal::TupleLiteral           then node.elements.any? { |element| type?(element) }
      when Crystal::Call                   then node.name == UNION && typed?(node)
      else                                      false
      end
    end

    # The names in `text_fields [:name, :size]` and `mapping({"name" => String})`.
    private def elements(argument : Crystal::ASTNode) : Array(Crystal::ASTNode)
      case argument
      when Crystal::ArrayLiteral, Crystal::TupleLiteral then argument.elements
      when Crystal::HashLiteral                         then argument.entries.map(&.key)
      else                                                   [argument]
      end
    end

    # `column name : String` and `text_field name`. A local variable is not the name of a member.
    private def field?(argument : Crystal::ASTNode, call : Crystal::Call) : Bool
      return true if argument.is_a?(Crystal::TypeDeclaration)

      declaring?(call) && !argument.is_a?(Crystal::Var) && !call.name.lchop(CLASS_PREFIX).in?(RequestDeclarations::ACCESSOR_MACROS)
    end

    private def add_accessor(argument : Crystal::ASTNode, call_name : String) : Nil
      name = RequestDeclarations.declared_name(argument)
      return unless name

      macro_name = call_name.lchop(CLASS_PREFIX)
      variable = macro_name == call_name ? "@#{name}" : "@@#{name}"
      type = declared_type(argument) || @variable_types.last?.try(&.[variable]?)
      RequestDeclarations.reader_names(name, macro_name).each { |reader| add_member(reader, type) }
    end

    private def add_field(argument : Crystal::ASTNode) : Nil
      RequestDeclarations.declared_name(argument).try { |name| add_member(name, declared_type(argument)) }
    end

    # A macro may declare a member for each name: `field :name, String`, `get "/users/:name"`, `mapping({name: String})`.
    private def add_name(node : Crystal::ASTNode) : Nil
      case node
      when Crystal::SymbolLiteral     then add_member(node.value, nil)
      when Crystal::StringLiteral     then node.value.scrub.scan(WORD) { |match| add_member(match[0], nil) }
      when Crystal::NamedTupleLiteral then node.entries.each { |entry| add_member(entry.key, nil) }
      end
    end

    # `{"title", String}` and `field(name: :title, type: String)`.
    private def add_names_beside_type(values : Array(Crystal::ASTNode)) : Nil
      values.each { |value| add_name(value) } if values.any? { |value| type?(value) }
    end

    private def add_names_in(list : Crystal::ASTNode) : Nil
      NodeFinder.found_in?(list) do |node|
        add_name(node)
        false
      end
    end

    private def add_member(name : String, type : Crystal::ASTNode?) : Nil
      (@members[name] ||= Array(Crystal::ASTNode?).new) << type
    end

    private def declared_type(argument : Crystal::ASTNode) : Crystal::ASTNode?
      argument.declared_type if argument.is_a?(Crystal::TypeDeclaration)
    end

    private def variable_types(body : Crystal::ASTNode) : Hash(String, Crystal::ASTNode)
      types = Hash(String, Crystal::ASTNode).new
      Flow.statements(body).each do |statement|
        next unless statement.is_a?(Crystal::TypeDeclaration)

        variable = statement.var
        types[variable.name] = statement.declared_type if variable.is_a?(Crystal::InstanceVar | Crystal::ClassVar)
      end
      types
    end
  end
end
