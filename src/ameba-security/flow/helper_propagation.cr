module Ameba::Security::Flow
  class HelperPropagation
    FIRST_FORWARDED_DEPTH = 2

    def initialize(@scope : HelperScope, sanitizers : CallPatternSet)
      @flow = ParameterFlow.new(sanitizers)
    end

    def run(drafts : Array(HelperDraft), max_depth : Int32) : Nil
      (FIRST_FORWARDED_DEPTH..max_depth).each { |depth| round(drafts, depth) }
    end

    def round(drafts : Array(HelperDraft), depth : Int32) : Nil
      drafts.each { |draft| forward(draft, depth) }
    end

    private def forward(draft : HelperDraft, depth : Int32) : Nil
      draft.calls.each do |call|
        @scope.reaches(call.node, draft.method.path, depth).each { |reach| adopt(draft.method, call, reach, depth) }
      end
    end

    private def adopt(method : HelperMethod, call : HelperCall, reach : HelperReach, depth : Int32) : Nil
      method.parameter_names.each do |name|
        next if method.places.has_key?(name) || !@flow.reaches?(name, reach.argument, call.frame)

        method.places[name] = HelperPlace.new(reach.path, reach.line, depth)
      end
    end
  end
end
