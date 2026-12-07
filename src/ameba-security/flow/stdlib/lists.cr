require "compiler/crystal/syntax"
require "../def_names"

ENTRY           = "prelude.cr"
NAMES           = "names"
TYPES           = "types"
USAGE           = "usage: lists (#{NAMES}|#{TYPES})"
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

def type_names(folder : String) : Array(String)
  collector = TypeNames.new
  Dir.glob(File.join(folder, "**", "*.cr")) do |path|
    next if Path[path].relative_to(folder).parts.first == COMPILER_FOLDER

    Crystal::Parser.new(File.read(path)).parse.accept(collector)
  end
  (collector.names - CONSTANT_VALUES).to_a.sort!
end

kind = ARGV.first? || abort USAGE
folder = Crystal::PATH.split(Process::PATH_DELIMITER).find { |path| File.exists?(File.join(path, ENTRY)) }
abort "standard library folder not found in #{Crystal::PATH}" unless folder

case kind
when NAMES then puts Ameba::Security::Flow::DefNames.in_folder(folder).join('\n')
when TYPES then puts type_names(folder).join('\n')
else            abort USAGE
end
