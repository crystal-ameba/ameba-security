require "spec"
require "ameba/spec/support"
require "../src/ameba-security"

alias Flow = Ameba::Security::Flow

def visit_flow(code : String, &block : Flow::Visitor::Callback)
  Flow::Visitor.new(Crystal::Parser.parse(code), &block)
end

def at_sink(code : String, &block : Ameba::AST::Scope -> T) : T? forall T
  result = nil
  visit_flow(code) do |node, scope|
    result = block.call(scope) if node.is_a?(Crystal::Call) && node.name == "sink"
  end
  result
end

def scope_at_sink(code : String) : Ameba::AST::Scope
  at_sink(code, &.itself) || raise "no sink call in the code"
end

def sink_values(code : String, name : String) : Array(String)?
  at_sink(code) { |scope| scope.find_variable(name).try(&.assignments.map(&.value.to_s)) }
end

def origin_of(
  code : String,
  sources : Array(Flow::TaintSource) = [Flow::RequestSource.new] of Flow::TaintSource,
  sanitizers : Array(String) = Array(String).new,
) : String?
  tracer = Flow::Tracer.new(sources, Flow::CallPatternSet.new(sanitizers))
  origin = nil
  visit_flow(code) do |node, scope|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    origin = tracer.origin(node.args.first, scope)
  end
  origin.try(&.to_s)
end

def constant_arg?(code : String) : Bool?
  result = nil
  visit_flow(code) do |node, scope|
    result = Flow.constant?(node.args.first, scope) if node.is_a?(Crystal::Call) && node.name == "sink"
  end
  result
end

def project_of(files : Hash(String, String)) : Flow::Project
  Flow::Project.new(Dir.current, {"shard.yml" => "name: app"}.merge(files))
end

def without_files(rule : T) : T forall T
  with_project(rule, Hash(String, String).new)
end

def with_project(rule : T, files : Hash(String, String)) : T forall T
  rule.project = project_of(files)
  rule
end
