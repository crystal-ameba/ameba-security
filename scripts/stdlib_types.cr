require "compiler/crystal/syntax"

USAGE           = "usage: crystal run scripts/stdlib_types.cr -- <standard library src folder> <output file>"
CONSTANT_VALUES = Set{"ENV"}
COMPILER_FOLDER = "compiler"
SEPARATOR       = "::"

class TypeNames < Crystal::Visitor
  getter names = Set(String).new

  @scope = [] of String

  def visit(node : Crystal::ClassDef | Crystal::ModuleDef)
    within(node.name) { node.body.accept(self) }
    false
  end

  def visit(node : Crystal::EnumDef | Crystal::LibDef | Crystal::AnnotationDef | Crystal::Alias)
    within(node.name) { }
    false
  end

  def visit(node : Crystal::ASTNode)
    true
  end

  private def within(path : Crystal::Path, &) : Nil
    outer = @scope
    @scope = (path.global? ? [] of String : outer) + path.names
    (outer.size + 1..@scope.size).each { |size| @names << @scope.first(size).join(SEPARATOR) }
    yield
    @scope = outer
  end
end

abort USAGE unless ARGV.size == 2

source, output = ARGV
collector = TypeNames.new
Dir.glob(File.join(source, "**", "*.cr")) do |path|
  next if Path[path].relative_to(source).parts.first == COMPILER_FOLDER

  Crystal::Parser.new(File.read(path)).parse.accept(collector)
end
File.write(output, (collector.names - CONSTANT_VALUES).to_a.sort!.join("\n") + "\n")
