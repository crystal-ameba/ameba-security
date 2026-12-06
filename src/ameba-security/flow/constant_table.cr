module Ameba::Security::Flow
  class ConstantTable < Crystal::Visitor
    MAX_HOPS = 8

    @values = Hash(String, Crystal::ASTNode).new
    @namespace = Array(String).new
    @source : Crystal::ASTNode?
    @collected = true

    def self.of(ast : Crystal::ASTNode) : ConstantTable
      table = new
      table.collect(ast)
      table
    end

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

      expected = name.lchop("::").split("::")
      node.names == expected || canonical(node) == expected
    end

    def collect(ast : Crystal::ASTNode) : Nil
      @collected = true
      ast.accept(self)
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
      @values[qualify(target)] = node.value if target.is_a?(Crystal::Path)
      true
    end

    def visit(node : Crystal::Alias)
      @values[qualify(node.name)] = node.value
      true
    end

    def visit(node : Crystal::ASTNode)
      true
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
