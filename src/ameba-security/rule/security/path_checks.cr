module Ameba::Rule::Security::PathChecks
  alias Flow = Ameba::Security::Flow

  EXPANDERS      = %w[expand_path expand realpath real_path normalize]
  CONTAINERS     = %w[starts_with? relative_to?]
  PARENT_SEGMENT = ".."
  PARENT_REGEX   = "\\.\\."
  ROOT_FOLDER    = "/"

  ARGUMENT_METHODS = Flow::Tracer::ARGUMENT_METHODS + ["/"]

  SANITIZERS = %w[
    File.basename #basename File.extname #extname
    sanitize_filename #sanitize_filename
    UUID.new UUID.parse UUID.parse?
  ]

  extend self

  def tracer(sources : Array(Flow::TaintSource), sanitizers : Array(String)) : Flow::Tracer
    patterns = Flow::CallPatternSet.from_config(sanitizers, SANITIZERS)
    Flow::Tracer.new(sources, patterns, argument_methods: ARGUMENT_METHODS)
  end

  def scope(frame : Flow::Frame) : Flow::Frame
    root = frame.root
    return root if root.node.is_a?(Crystal::Def)

    current = frame
    while parent = current.parent
      break if parent.root?

      current = parent
    end
    current
  end

  def contained?(frame : Flow::Frame) : Bool
    scope = scope(frame)
    expanded_and_checked?(scope) || parent_guard?(scope) || rooted_expansion?(scope)
  end

  def contains?(node : Crystal::ASTNode, &predicate : Crystal::ASTNode -> Bool) : Bool
    finder = NodeFinder.new(predicate)
    node.accept(finder)
    finder.found?
  end

  private def expanded_and_checked?(scope : Flow::Frame) : Bool
    EXPANDERS.any? { |name| scope.calls?(name) } && CONTAINERS.any? { |name| scope.calls?(name) }
  end

  private def rooted_expansion?(scope : Flow::Frame) : Bool
    contains?(scope.node) do |node|
      node.is_a?(Crystal::Call) && node.name.in?(EXPANDERS) && node.args.any? { |argument| root_folder?(argument) }
    end
  end

  private def root_folder?(node : Crystal::ASTNode) : Bool
    node.is_a?(Crystal::StringLiteral) && node.value == ROOT_FOLDER
  end

  private def parent_guard?(scope : Flow::Frame) : Bool
    contains?(scope.node) { |node| parent_literal?(node) }
  end

  private def parent_literal?(node : Crystal::ASTNode) : Bool
    case node
    when Crystal::StringLiteral then node.value == PARENT_SEGMENT
    when Crystal::RegexLiteral
      value = node.value
      value.is_a?(Crystal::StringLiteral) && value.value.includes?(PARENT_REGEX)
    else false
    end
  end

  private class NodeFinder < Crystal::Visitor
    getter? found = false

    def initialize(@predicate : Crystal::ASTNode -> Bool)
    end

    def visit(node : Crystal::ASTNode) : Bool
      @found = true if !@found && @predicate.call(node)
      !@found
    end
  end
end
