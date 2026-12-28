module Ameba::Security::Flow
  class ConstantTable < Crystal::Visitor
    MAX_HOPS = 8

    @values = Hash(String, Crystal::ASTNode).new
    @namespace = Array(String).new
    @source : Crystal::ASTNode?
    @collected = true
    @renames = false

    def self.deferred(ast : Crystal::ASTNode) : ConstantTable
      table = new
      table.defer(ast)
      table
    end

    def self.empty : ConstantTable
      new
    end

    def resolve(node : Crystal::ASTNode) : Crystal::ASTNode
      return node unless node.is_a?(Crystal::Path)

      lookup(node.names, node.global?) || node
    end

    def canonical(node : Crystal::ASTNode?) : Array(String)?
      return unless node.is_a?(Crystal::Path)

      names = node.names
      return names unless renames?

      global = node.global?
      seen = Set{names.join("::")}
      MAX_HOPS.times do
        expanded = expand(names, global) || break
        names, global = expanded
        break unless seen.add?(names.join("::"))
      end
      names
    end

    def named?(node : Crystal::ASTNode?, name : String) : Bool
      return false unless node.is_a?(Crystal::Path)

      name = name.lchop("::")
      joined?(node.names, name) || joined?(canonical(node), name)
    end

    def defer(ast : Crystal::ASTNode) : Nil
      @source = ast
      @collected = false
    end

    def visit(node : Crystal::ClassDef | Crystal::ModuleDef)
      @namespace.concat(node.name.names)
      true
    end

    def end_visit(node : Crystal::ClassDef | Crystal::ModuleDef)
      @namespace.pop(node.name.names.size)
    end

    def visit(node : Crystal::Assign)
      target = node.target
      store(target, node.value) if target.is_a?(Crystal::Path)
      true
    end

    def visit(node : Crystal::Alias)
      store(node.name, node.value)
      true
    end

    def visit(node : Crystal::ASTNode)
      true
    end

    private def store(name : Crystal::Path, value : Crystal::ASTNode) : Nil
      @values[qualify(name)] = value
      @renames = true if value.is_a?(Crystal::Path)
    end

    # Only a constant with a path as its value gives another name to a path.
    private def renames? : Bool
      values
      @renames
    end

    # The sizes differ for most names, and then nothing is joined.
    private def joined?(names : Array(String)?, name : String) : Bool
      !names.nil? && names.sum(&.bytesize) + 2 * (names.size - 1) == name.bytesize && names.join("::") == name
    end

    private def qualify(path : Crystal::Path) : String
      names = path.global? ? path.names : @namespace + path.names
      names.join("::")
    end

    private def expand(names : Array(String), global : Bool) : {Array(String), Bool}?
      names.size.downto(1) do |size|
        value = lookup(names.first(size), global)
        next unless value.is_a?(Crystal::Path)

        expanded = value.names + names.skip(size)
        return {expanded, value.global?} unless expanded == names
      end
    end

    private def lookup(names : Array(String), global : Bool) : Crystal::ASTNode?
      values = self.values
      return if values.empty?

      key = names.join("::")
      return values[key]? if global || values.has_key?(key)

      suffix = "::#{key}"
      found = nil
      values.each { |name, value| found = value if name.ends_with?(suffix) }
      found
    end

    protected def values : Hash(String, Crystal::ASTNode)
      unless @collected
        @collected = true
        @source.try(&.accept(self))
      end
      @values
    end
  end
end
