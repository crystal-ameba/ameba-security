require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows loading a record by an id from the request through a lookup on the whole table.
  #
  # When nothing ties the record to the current user, another user's id gives
  # another user's record. A lookup whose query chain starts at a constant, has
  # no scoping call with an argument or a block, and takes an id that derives
  # from request data is reported. A record that is passed to an authorization
  # call, or whose owner is compared with the current user, is reported at low
  # confidence only. A call counts as one when a word of its name, or of the
  # name of its receiver, is in `AuthorizationNames`.
  #
  # This is an audit rule: it reports nothing by default. `MinConfidence: Medium`
  # shows lookups in a handler that changes data, and `MinConfidence: Low` shows
  # every other lookup of this kind.
  #
  # For example, this is considered invalid:
  #
  # ```
  # delete "/drafts/:draft_id" do
  #   draft = DraftQuery.find(draft_id)
  #   draft.delete
  # end
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # delete "/drafts/:draft_id" do
  #   draft = DraftQuery.new.user_id(current_user.id).find(draft_id)
  #   draft.delete
  # end
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/UnscopedRecordLookup:
  #   Enabled: true
  #   MinConfidence: High
  #   LookupMethods: [find, find!]
  #   AuthorizationNames: [policy, authorize, authorized, authorise, authorised, authorization, can, allowed, permit, permitted, permission, owner, ability]
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-639](https://cwe.mitre.org/data/definitions/639.html)
  class UnscopedRecordLookup < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows loading a record by an id from the request through an unscoped lookup"
      lookup_methods %w[find find!], as: Array(String)
      authorization_names %w[policy authorize authorized authorise authorised authorization can allowed permit permitted permission owner ability], as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    MEDIUM_MSG = "Record is loaded by an id from the request and changed with no ownership check; scope the query to the current user or check the record first"
    LOW_MSG    = "Record is loaded by an id from the request; check that the client may access it"

    CHANGING_VERBS = %w[post put patch delete]
    ROUTE_VERBS    = CHANGING_VERBS + %w[get head options trace]
    CURRENT_PREFIX = "current_"
    COMPARISONS    = %w[== !=]
    WORD_BREAK     = /[^a-z]+/

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless unscoped_lookup?(node)
      return unless id = node.args.first?
      return unless tracer.origin(id, frame)

      report(source, node, *verdict(node, frame))
    end

    private def unscoped_lookup?(call : Crystal::Call) : Bool
      return false unless call.name.in?(lookup_methods)

      chain_from_constant?(call.obj)
    end

    private def chain_from_constant?(node : Crystal::ASTNode?) : Bool
      case node
      when Crystal::Path then true
      when Crystal::Call then node.args.empty? && node.named_args.nil? && node.block.nil? && chain_from_constant?(node.obj)
      else                    false
      end
    end

    private def verdict(lookup : Crystal::Call, frame : Flow::Frame) : {String, Confidence}
      route = enclosing_route(frame)
      return {LOW_MSG, Confidence::Low} unless route && route[:verb].in?(CHANGING_VERBS)
      return {LOW_MSG, Confidence::Low} if authorized?(lookup, route[:scope])

      {MEDIUM_MSG, Confidence::Medium}
    end

    private def enclosing_route(frame : Flow::Frame) : NamedTuple(verb: String, scope: Crystal::ASTNode)?
      frame.ancestors.reverse_each do |ancestor|
        next unless ancestor.is_a?(Crystal::Call) && ancestor.block && ancestor.obj.nil?

        verb = ancestor.name.downcase
        return {verb: verb, scope: ancestor} if verb.in?(ROUTE_VERBS)
      end
      annotated_route(frame.root)
    end

    private def annotated_route(root : Flow::Frame) : NamedTuple(verb: String, scope: Crystal::ASTNode)?
      root.annotations.each do |marker|
        verb = marker.path.names.last.downcase
        return {verb: verb, scope: root.node} if verb.in?(ROUTE_VERBS)
      end
    end

    private def authorized?(lookup : Crystal::Call, scope : Crystal::ASTNode) : Bool
      records = record_forms(lookup, scope)
      finder = AuthorizationFinder.new(records, authorization_names.map(&.downcase))
      scope.accept(finder)
      finder.found?
    end

    private def record_forms(lookup : Crystal::Call, scope : Crystal::ASTNode) : Set(String)
      collector = RecordCollector.new(lookup)
      scope.accept(collector)
      collector.forms
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource)
    end

    private class RecordCollector < Crystal::Visitor
      getter forms : Set(String)

      def initialize(@lookup : Crystal::Call)
        @forms = Set{@lookup.to_s}
      end

      def visit(node : Crystal::Assign)
        @forms << node.target.to_s if wraps_lookup?(node.value)
        true
      end

      def visit(node : Crystal::ASTNode)
        true
      end

      private def wraps_lookup?(value : Crystal::ASTNode) : Bool
        current = value
        while current
          return true if current.same?(@lookup)

          current = current.is_a?(Crystal::Call) ? current.obj : nil
        end
        false
      end
    end

    private class AuthorizationFinder < Crystal::Visitor
      getter? found = false

      def initialize(@records : Set(String), @names : Array(String))
      end

      def visit(node : Crystal::Call)
        @found ||= authorization_call?(node) || owner_comparison?(node)
        !@found
      end

      def visit(node : Crystal::ASTNode)
        !@found
      end

      private def authorization_call?(call : Crystal::Call) : Bool
        return false unless named_like_check?(call)

        call.args.any? { |argument| @records.includes?(argument.to_s) }
      end

      private def named_like_check?(call : Crystal::Call) : Bool
        (words(call.name) + words(receiver_name(call.obj))).any?(&.in?(@names))
      end

      private def words(name : String) : Array(String)
        name.underscore.split(WORD_BREAK, remove_empty: true)
      end

      private def receiver_name(node : Crystal::ASTNode?) : String
        case node
        when Crystal::Path then node.names.last
        when Crystal::Call then node.name
        when Crystal::Var  then node.name
        else                    ""
        end
      end

      private def owner_comparison?(call : Crystal::Call) : Bool
        return false unless call.name.in?(COMPARISONS) && (receiver = call.obj) && (other = call.args.first?)

        record_member_and_user?(receiver, other) || record_member_and_user?(other, receiver)
      end

      private def record_member_and_user?(member : Crystal::ASTNode, other : Crystal::ASTNode) : Bool
        member.is_a?(Crystal::Call) && member.obj.try { |record| @records.includes?(record.to_s) } == true && current_user?(other)
      end

      private def current_user?(node : Crystal::ASTNode) : Bool
        finder = CurrentUserFinder.new
        node.accept(finder)
        finder.found?
      end
    end

    private class CurrentUserFinder < Crystal::Visitor
      getter? found = false

      def visit(node : Crystal::Call)
        @found ||= node.name.starts_with?(CURRENT_PREFIX)
        !@found
      end

      def visit(node : Crystal::ASTNode)
        !@found
      end
    end
  end
end
