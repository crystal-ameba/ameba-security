module Ameba::Security::Flow
  class HelperIndex
    MAX_HOPS = 3

    alias Sink = Crystal::ASTNode, AST::Scope -> Array(Crystal::ASTNode)

    @scope : HelperScope?
    @detects : Bool?
    @detects_known = false

    def self.empty : HelperIndex
      new(Crystal::Nop.new) { Array(Crystal::ASTNode).new }
    end

    def initialize(
      @ast : Crystal::ASTNode,
      @sanitizers : CallPatternSet = CallPatternSet.new,
      @path : String = "",
      @shared : SharedHelpers? = nil,
      @options : HelperOptions = HelperOptions.new,
      @text : String? = nil,
      &@sink : Sink
    )
    end

    def reaches(call : Crystal::Call) : Array(HelperReach)
      scope.reaches(call, @path)
    end

    def dangerous_argument(call : Crystal::Call) : Crystal::ASTNode?
      reaches(call).first?.try(&.argument)
    end

    private def scope : HelperScope
      @scope ||= build_scope
    end

    private def build_scope : HelperScope
      shared = @shared
      return HelperScope.new(nil, HelperTable.empty, nil) unless relevant?(shared)

      drafts = HelperScan.new(@ast, @path, @sanitizers, @options, detects?, &@sink).drafts
      scope = HelperScope.new(shared.try(&.project), HelperTable.new(drafts.map(&.method)), shared.try(&.table), @path, shared ? @ast : nil)
      HelperPropagation.new(scope, @sanitizers).run(drafts, shared ? MAX_HOPS : 1)
      scope
    end

    private def relevant?(shared : SharedHelpers?) : Bool
      text = @text
      return true if shared.nil? || text.nil? || @options.hint.nil?

      detects? || shared.mentions_dangerous?(text)
    end

    private def detects? : Bool
      @detects = detection unless @detects_known
      @detects_known = true
      @detects || false
    end

    private def detection : Bool
      text = @text
      text.nil? || (@options.candidate_in?(@ast) && @options.hint_matches?(text))
    end
  end
end
