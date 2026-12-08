module Ameba::Security::Support::PathChecks
  enum Guard
    None
    Checked
    Rooted
  end

  record Traced, node : Crystal::ASTNode, frame : Flow::Frame

  EXPANDERS      = %w[expand_path expand realpath real_path normalize]
  ROOT_EXPANDERS = %w[expand_path expand]
  ROOT_FOLDER    = "/"
  MAX_DEPTH      = 6
  PASS_THROUGH   = %w[to_s not_nil!]

  ARGUMENT_METHODS = Flow::Tracer::ARGUMENT_METHODS + ["/"]

  BUILDERS     = Flow::CallPatternSet.new(%w[File.join Path.[] Path.new])
  CONSTRUCTORS = Flow::CallPatternSet.new(%w[Path.[] Path.new])

  BASE_NAMES         = %w[File.basename basename stem]
  DEFAULT_SANITIZERS = %w[File.extname extension UUID.new UUID.parse?] + BASE_NAMES

  extend self

  def tracer(sources : Array(Flow::TaintSource), sanitizers : Array(String), base_names : Bool = true) : Flow::Tracer
    entries = base_names ? sanitizers : sanitizers.reject { |entry| base_name?(entry) }
    Flow::Tracer.new(sources, Flow::CallPatternSet.from_config(entries), argument_methods: ARGUMENT_METHODS)
  end

  def guard(tracer : Flow::Tracer, argument : Crystal::ASTNode, call : Crystal::Call?, frame : Flow::Frame) : Guard
    traced = Array(Traced).new
    collect(tracer, argument, frame, traced, Set(UInt64).new, 0)
    return Guard::Rooted if rooted?(argument, frame, traced)
    return Guard::Checked if checked?(traced, call, frame.unit)

    Guard::None
  end

  private def base_name?(entry : String) : Bool
    pattern = Flow::CallPatternSet.config_pattern(entry)
    BASE_NAMES.any? { |name| Flow::CallPatternSet.config_pattern(name) == pattern }
  end

  private def collect(tracer : Flow::Tracer, node : Crystal::ASTNode, frame : Flow::Frame, traced : Array(Traced), seen : Set(UInt64), depth : Int32) : Nil
    return if depth > MAX_DEPTH || !seen.add?(node.object_id)

    gather(node).each do |part|
      next unless tracer.reach(part, frame)

      traced << Traced.new(part, frame)
      next unless part.is_a?(Crystal::Var)

      frame.lookup(part.name).try(&.assignments.each { |assignment| collect(tracer, assignment.value, assignment.frame, traced, seen, depth + 1) })
    end
  end

  private def gather(node : Crystal::ASTNode) : Array(Crystal::ASTNode)
    collector = NodeCollector.new
    node.accept(collector)
    collector.nodes
  end

  private def checked?(traced : Array(Traced), call : Crystal::Call?, scope : Flow::Frame) : Bool
    expansions = expansions(scope.node)
    checks = Flow::ValueChecks.new(scope.node) { |form| expansions[form]? || Array(String).new }
    seeds = Set(String).new
    traced.each { |entry| seeds.concat(checks.seeds(entry.node, entry.frame)) }
    call ? checks.checked?(seeds, call) : checks.checked?(seeds)
  end

  private def expansions(scope : Crystal::ASTNode) : Hash(String, Array(String))
    found = Hash(String, Array(String)).new { |hash, key| hash[key] = Array(String).new }
    gather(scope).each do |node|
      next unless node.is_a?(Crystal::Call) && node.name.in?(EXPANDERS)

      ([node.obj] + node.args).compact.each { |part| found[part.to_s] << node.to_s }
    end
    found
  end

  private def rooted?(argument : Crystal::ASTNode, frame : Flow::Frame, traced : Array(Traced)) : Bool
    traced.any? do |entry|
      expansion = entry.node
      rooted_expansion?(expansion) && !whole?(argument, frame, expansion, 0)
    end
  end

  private def rooted_expansion?(node : Crystal::ASTNode) : Bool
    node.is_a?(Crystal::Call) && node.name.in?(ROOT_EXPANDERS) && node.args.any? { |argument| root_folder?(argument) }
  end

  private def root_folder?(node : Crystal::ASTNode) : Bool
    node.is_a?(Crystal::StringLiteral) && node.value == ROOT_FOLDER
  end

  private def whole?(node : Crystal::ASTNode, frame : Flow::Frame, expansion : Crystal::ASTNode, depth : Int32) : Bool
    return false if depth > MAX_DEPTH
    return true if node.same?(expansion)

    case node
    when Crystal::Var
      assignments = frame.assignments(node.name)
      !assignments.empty? && assignments.all? { |assignment| whole?(assignment.value, assignment.frame, expansion, depth + 1) }
    when Crystal::Call
      node.args.empty? && node.name.in?(PASS_THROUGH) && !!node.obj.try { |obj| whole?(obj, frame, expansion, depth + 1) }
    else false
    end
  end

  private class NodeCollector < Crystal::Visitor
    getter nodes = Array(Crystal::ASTNode).new

    def visit(node : Crystal::ASTNode) : Bool
      nodes << node
      true
    end
  end
end
