require "compiler/crystal/syntax"
require "../def_names"

alias DefNames = Ameba::Security::Flow::DefNames

ENTRY           = "prelude.cr"
NAMES           = "names"
MEMBERS         = "members"
TYPES           = "types"
USAGE           = "usage: lists (#{NAMES}|#{MEMBERS}|#{TYPES})"
CONSTANT_VALUES = Set{"ENV"}
COMPILER_FOLDER = "compiler"
SEPARATOR       = "::"

# The types that request data can have. A server has a member `listen`, but no request leads to a server.
REQUEST_VALUE_FILES = %w[
  object reference value struct nil bool char symbol int float number string
  array deque set slice hash tuple named_tuple range enumerable indexable iterable iterator comparable
  exception regex regex/* time time/* path io io/* file file/* uuid uri uri/* mime/* json/any yaml/any
  csv xml/node xml/node_set socket/address
  http/common http/content http/cookie http/cookies http/formdata http/formdata/* http/headers http/params http/request
  http/server/context http/server/response
]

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

def member_names(folder : String) : Array(String)
  DefNames.in_folder(folder, "{#{REQUEST_VALUE_FILES.join(',')}}.cr") { |text| DefNames.in(text) + DefNames.of_accessors(text) }
end

kind = ARGV.first? || abort USAGE
folder = Crystal::PATH.split(Process::PATH_DELIMITER).find { |path| File.exists?(File.join(path, ENTRY)) }
abort "standard library folder not found in #{Crystal::PATH}" unless folder

case kind
when NAMES   then puts DefNames.in_folder(folder) { |text| DefNames.in(text) }.join('\n')
when MEMBERS then puts member_names(folder).join('\n')
when TYPES   then puts type_names(folder).join('\n')
else              abort USAGE
end
