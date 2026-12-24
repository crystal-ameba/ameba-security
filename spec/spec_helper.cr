require "spec"
require "ameba/spec/support"
require "../src/ameba-security"

alias Flow = Ameba::Security::Flow

def visit_flow(code : String, helpers : Flow::HelperIndex? = nil, &block : Flow::Visitor::Callback)
  Flow::Visitor.new(Crystal::Parser.parse(code), helpers, &block)
end

def at_sink(code : String, &block : Flow::Frame -> T) : T? forall T
  result = nil
  visit_flow(code) do |node, frame|
    result = block.call(frame) if node.is_a?(Crystal::Call) && node.name == "sink"
  end
  result
end

def frame_at_sink(code : String) : Flow::Frame
  at_sink(code, &.itself) || raise "no sink call in the code"
end

def sink_values(code : String, name : String) : Array(String)?
  at_sink(code) { |frame| frame.lookup(name).try(&.values.map(&.to_s)) }
end

def origin_of(
  code : String,
  sources : Array(Flow::TaintSource) = [Flow::RequestSource.new] of Flow::TaintSource,
  sanitizers : Array(String) = Array(String).new,
) : String?
  tracer = Flow::Tracer.new(sources, Flow::CallPatternSet.new(sanitizers))
  origin = nil
  visit_flow(code) do |node, frame|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    origin = tracer.origin(node.args.first, frame)
  end
  origin.try(&.to_s)
end

def constant_arg?(code : String) : Bool?
  result = nil
  visit_flow(code) do |node, frame|
    result = Flow.constant?(node.args.first, frame) if node.is_a?(Crystal::Call) && node.name == "sink"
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
