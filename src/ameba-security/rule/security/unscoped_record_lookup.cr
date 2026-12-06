require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows loading a record by an id from the request through a lookup on the whole table.
  #
  # When nothing ties the record to the current user, another user's id gives
  # another user's record. A lookup on a type name, with a key that derives
  # from request data, is reported. `LookupMethods` holds the lookup names: by
  # default `find`, `find!`, `find_by` and `find_by!` of Granite (Jennifer and
  # Clear have the first two, Avram has `find`). A number conversion of the key
  # (`to_i64`) does not hide it. A chain is scoped when one of its calls takes
  # a value of the current user (a call, variable or instance variable whose
  # name starts with one of `CurrentPrefixes`); arguments that are only
  # literals do not scope. A record that is passed to an authorization call,
  # or whose owner is compared with the current user, is reported at low
  # confidence only. A call counts as one when a word of its name, or of the
  # name of its receiver, is in `AuthorizationNames`. A constant in constant
  # case (`ITEMS.find`) is a value, not a record class. Query chains such as
  # `where(...).first` and `find?` are not covered.
  #
  # `AuthorizationNames`, `CurrentPrefixes` and `KeyNames` (the criteria that
  # name the record key for `find_by`) are naming conventions that a project
  # can change.
  #
  # This is an audit rule: it reports nothing with default settings.
  # `MinConfidence: Medium` shows lookups in a handler that changes data, and
  # `MinConfidence: Low` shows every other lookup of this kind.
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
  #   MinConfidence: Low
  #   LookupMethods: [find, find!, find_by, find_by!]
  #   KeyNames: [id]
  #   CurrentPrefixes: [current_]
  #   AuthorizationNames: [policy, authorize, authorized, authorise, authorised, authorization, can, allowed, permit, permitted, permission, owner, ability]
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-639](https://cwe.mitre.org/data/definitions/639.html)
  #
  # Docs: [Granite](https://github.com/amberframework/granite), [Jennifer](https://github.com/imdrasil/jennifer.cr), [Avram](https://github.com/luckyframework/avram), [Clear](https://github.com/anykeyh/clear)
  class UnscopedRecordLookup < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows loading a record by an id from the request through an unscoped lookup"
      lookup_methods %w[find find! find_by find_by!], as: Array(String)
      key_names %w[id], as: Array(String)
      current_prefixes %w[current_], as: Array(String)
      authorization_names %w[policy authorize authorized authorise authorised authorization can allowed permit permitted permission owner ability], as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    MEDIUM_MSG = "Record is loaded by an id from the request and changed with no ownership check; scope the query to the current user or check the record first"
    LOW_MSG    = "Record is loaded by an id from the request; check that the client may access it"
    MAY_MSG    = "Record may be loaded by an id from the request; check that the client may access it"

    CHANGING_VERBS = %w[post put patch delete]
    ROUTE_VERBS    = CHANGING_VERBS + %w[get head options trace]
    FIND_BY_PREFIX = "find_by"
    CONSTANT_CASE  = /\A[A-Z0-9_]+\z/
    ID_NEUTRAL     = Flow::Tracer::NEUTRAL_METHODS.reject { |name| name.starts_with?("to_i") || name.starts_with?("to_u") }
    COMPARISONS    = %w[== !=]
    WORD_BREAK     = /[^a-z]+/

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless node.name.in?(lookup_methods) && unscoped_chain?(node.obj)
      return unless reach = lookup_reach(node, frame)

      message, confidence = verdict(node, frame)
      return report(source, node, message, confidence) if reach.direct

      confidence.lower.try { |lowered| report(source, node, MAY_MSG, lowered) }
    end

    private def lookup_reach(call : Crystal::Call, frame : Flow::Frame) : Flow::Tracer::Reach?
      reaches = lookup_keys(call).compact_map { |key| tracer.reach(key, frame) }
      reaches.find(&.direct) || reaches.first?
    end

    private def lookup_keys(call : Crystal::Call) : Array(Crystal::ASTNode)
      keys = call.named_args.try(&.select(&.name.in?(key_names)).map(&.value)) || Array(Crystal::ASTNode).new
      first = call.args.first?
      case first
      when Crystal::NamedTupleLiteral then keys.concat(first.entries.select(&.key.in?(key_names)).map(&.value))
      when Crystal::HashLiteral       then keys.concat(first.entries.select { |entry| criterion?(entry.key) }.map(&.value))
      when Crystal::ASTNode           then keys << first unless call.name.starts_with?(FIND_BY_PREFIX)
      end
      keys
    end

    private def criterion?(key : Crystal::ASTNode) : Bool
      case key
      when Crystal::SymbolLiteral, Crystal::StringLiteral then key.value.in?(key_names)
      else                                                     false
      end
    end

    private def unscoped_chain?(node : Crystal::ASTNode?) : Bool
      case node
      when Crystal::Path then !node.names.last.matches?(CONSTANT_CASE)
      when Crystal::Call then !scoping?(node) && unscoped_chain?(node.obj)
      else                    false
      end
    end

    private def scoping?(call : Crystal::Call) : Bool
      nodes = call.args + (call.named_args.try(&.map(&.value)) || Array(Crystal::ASTNode).new)
      call.block.try { |block| nodes << block.body }
      nodes.any? { |node| current_value?(node) }
    end

    private def current_value?(node : Crystal::ASTNode) : Bool
      finder = CurrentFinder.new(current_prefixes)
      node.accept(finder)
      finder.found?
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
        verb = annotation_verb(marker, root)
        return {verb: verb, scope: root.node} if verb && verb.in?(ROUTE_VERBS)
      end
    end

    private def annotation_verb(marker : Crystal::Annotation, root : Flow::Frame) : String?
      Flow::RequestSource.route_name(marker, root).try(&.downcase)
    end

    private def authorized?(lookup : Crystal::Call, scope : Crystal::ASTNode) : Bool
      records = record_forms(lookup, scope)
      finder = AuthorizationFinder.new(records, authorization_names.map(&.downcase), current_prefixes)
      scope.accept(finder)
      finder.found?
    end

    private def record_forms(lookup : Crystal::Call, scope : Crystal::ASTNode) : Set(String)
      collector = RecordCollector.new(lookup)
      scope.accept(collector)
      collector.forms
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource, Flow::CallPatternSet.new, ID_NEUTRAL)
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

      def initialize(@records : Set(String), @names : Array(String), @prefixes : Array(String))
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
        finder = CurrentFinder.new(@prefixes)
        node.accept(finder)
        finder.found?
      end
    end

    private class CurrentFinder < Crystal::Visitor
      getter? found = false

      def initialize(@prefixes : Array(String))
      end

      def visit(node : Crystal::Call | Crystal::Var | Crystal::InstanceVar)
        @found ||= current_name?(node.name.lchop('@'))
        !@found
      end

      def visit(node : Crystal::ASTNode)
        !@found
      end

      private def current_name?(name : String) : Bool
        @prefixes.any? { |prefix| name.starts_with?(prefix) }
      end
    end
  end
end
