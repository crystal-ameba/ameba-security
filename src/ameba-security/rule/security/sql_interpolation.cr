require "../../support/request_data"

module Ameba::Rule::Security
  # A rule that disallows building SQL from interpolated values.
  #
  # Request data that is seen going into a SQL string is reported at any
  # position, quoted or not. A value of unknown origin is reported only
  # between single quotes, or as an element of a list that is quoted one by
  # one, because only there the code itself builds the literal. With default
  # settings the first case (high confidence) is reported; `MinConfidence:
  # Medium` shows the second. A string counts as SQL by its text, not by the
  # call that receives it, and only interpolated strings are examined:
  # `String.build`, `+` and `%` are not followed. Doubling quotes with `gsub`
  # lowers the level by one step, since backslashes may still need escaping.
  #
  # `Sanitizers` lists the helpers that escape a value (the defaults are the
  # ones of the PostgreSQL driver; add the helper of your own database layer).
  # `IgnoredNames` lists names that hold identifiers and applies only to
  # values of unknown origin. These are naming conventions that a project can
  # change.
  #
  # For example, this is considered invalid:
  #
  # ```
  # db.query_all("select id from users where name = '#{name}'")
  # db.query_all("select id from users where id = #{params["id"]}")
  # ids = list.join(",") { |id| "'#{id}'" }
  # db.query_all("select id from users where id in (#{ids})")
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # db.query_all("select id from users where name = $1", name)
  # db.query_all("select id from users where id = any($1)", list)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/SqlInterpolation:
  #   Enabled: true
  #   MinConfidence: High
  #   Sanitizers: [escape_literal, escape_identifier]
  #   IgnoredNames: [table_name, table, tables, columns, column]
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-89](https://cwe.mitre.org/data/definitions/89.html)
  class SqlInterpolation < Base
    include Support::RequestData

    properties do
      since_version "0.1.0"
      description "Disallows building SQL from interpolated values"
      sanitizers ["escape_literal", "escape_identifier"] of String, as: Array(String)
      ignored_names ["table_name", "table", "tables", "columns", "column"] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    PIECE_MSG       = "Value is quoted by hand inside SQL; bind it as a query parameter"
    REQUEST_MSG     = "Request data is built into SQL by text; bind it as a query parameter"
    REQUEST_MAY_MSG = "Request data may be built into SQL by text; bind it as a query parameter"
    LIST_MSG        = "List is quoted by hand for SQL; bind each element as a query parameter"
    LIST_MAY_MSG    = "List may be quoted by hand for SQL; bind each element as a query parameter"

    MIGRATION_FOLDERS = %w[migrations migration migrate]

    @[YAML::Field(ignore: true)]
    @sanitizer_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @request_tracer : Flow::Tracer?

    protected def examine(source : Source) : Nil
      return if migration?(source)

      scan = Scan.new(sanitizer_patterns, ignored_names, request_tracer)
      Flow::Visitor.walk(source.ast, scan)
      scan.findings.each { |finding| report(source, finding.node, finding.message, finding.confidence) }
    end

    private def migration?(source : Source) : Bool
      folder_names(source).any?(&.in?(MIGRATION_FOLDERS))
    end

    private def request_tracer : Flow::Tracer
      @request_tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource, sanitizer_patterns)
    end

    private def sanitizer_patterns : Flow::CallPatternSet
      @sanitizer_patterns ||= Flow::CallPatternSet.from_config(sanitizers)
    end

    private record Finding, node : Crystal::ASTNode, message : String, confidence : Confidence

    private class Scan
      include Flow::Listener

      SQL_PATTERNS = [
        /\bselect\b[^']+\bfrom\b/im,
        /\binsert\s+into\b/i,
        /\bupdate\b[^']+\bset\b/im,
        /\bdelete\s+from\b/i,
        /\bwhere\b.*[=<>]/im,
        /\bin\s*\(/i,
        /\bshow\s+\w+\s+like\b/i,
        /\bvalues\s*\(\s*'/i,
      ]

      QUOTE            = "'"
      WILDCARD         = "%"
      LEADING_QUOTE    = /'%?\z/
      TRAILING_QUOTE   = /\A%?'/
      LITERAL_GAP      = "\0"
      LIKE_BEFORE      = /\b(?:where|and|or|on)\s+[\w."`]+\s+(?:not\s+)?i?like\s+'%?\z/i
      GSUB             = "gsub"
      QUOTE_CHAR       = '\''
      SELF             = "self"
      JOIN             = "join"
      MAP              = "map"
      TEXT_TYPE        = "String"
      NIL_TYPE         = "Nil"
      TEXT_COLLECTIONS = %w[Array Enumerable Indexable Set Iterator]
      QUOTED_ELEMENT   = 3
      LIST_BEFORE      = [QUOTE, QUOTE + WILDCARD]
      LIST_AFTER       = [QUOTE, WILDCARD + QUOTE]

      @findings = [] of Finding
      @lists = [] of Crystal::Call
      @consumed = Set(UInt64).new

      def initialize(@sanitizers : Flow::CallPatternSet, @ignored : Array(String), @request_tracer : Flow::Tracer)
      end

      def on_node(node : Crystal::StringInterpolation, frame : Flow::Frame) : Nil
        statement = sql?(node)
        pieces = node.expressions

        pieces.each_with_index do |piece, index|
          next if piece.is_a?(Crystal::StringLiteral)

          if found = quoted_list(piece, frame)
            list, list_frame = found
            @consumed << list.object_id
            @findings << list_finding(piece, list, list_frame) if statement
          elsif statement
            check_piece(piece, frame, between_quotes?(pieces, index))
          elsif like_before?(pieces, index) && between_quotes?(pieces, index)
            check_piece(piece, frame, true)
          end
        end
      end

      def on_node(node : Crystal::Call, frame : Flow::Frame) : Nil
        @lists << node if node.name == JOIN && quoted_join?(node, frame)
      end

      def findings : Array(Finding)
        unconsumed = @lists.reject { |list| @consumed.includes?(list.object_id) }
        @findings + unconsumed.map { |list| Finding.new(list, LIST_MSG, Confidence::Medium) }
      end

      private def sql?(node : Crystal::StringInterpolation) : Bool
        text = node.expressions.compact_map(&.as?(Crystal::StringLiteral)).join(LITERAL_GAP, &.value)
        SQL_PATTERNS.any?(&.matches?(text))
      end

      private def like_before?(expressions : Array(Crystal::ASTNode), index : Int32) : Bool
        joined(literals_before(expressions, index)).matches?(LIKE_BEFORE)
      end

      private def literals_before(expressions : Array(Crystal::ASTNode), index : Int32) : Array(Crystal::ASTNode)
        expressions[0...index].reverse.take_while(&.is_a?(Crystal::StringLiteral)).reverse
      end

      private def between_quotes?(expressions : Array(Crystal::ASTNode), index : Int32) : Bool
        after = expressions[(index + 1)..].take_while(&.is_a?(Crystal::StringLiteral))
        joined(literals_before(expressions, index)).matches?(LEADING_QUOTE) && joined(after).matches?(TRAILING_QUOTE)
      end

      private def joined(literals : Array(Crystal::ASTNode)) : String
        literals.join(&.as(Crystal::StringLiteral).value)
      end

      private def check_piece(piece : Crystal::ASTNode, frame : Flow::Frame, quoted : Bool) : Nil
        return if fixed?(piece, frame)

        reach = @request_tracer.reach(piece, frame)
        return add_finding(piece, PIECE_MSG, unknown_confidence(piece, frame)) if reach.nil? && quoted
        return unless reach

        direct = reach.direct
        add_finding(piece, direct ? REQUEST_MSG : REQUEST_MAY_MSG, direct ? Confidence::High : Confidence::Medium)
      end

      private def add_finding(piece : Crystal::ASTNode, message : String, confidence : Confidence?) : Nil
        confidence = confidence.try(&.lower) if quote_escaped?(piece)
        @findings << Finding.new(piece, message, confidence) if confidence
      end

      private def fixed?(piece : Crystal::ASTNode, frame : Flow::Frame) : Bool
        Flow.constant?(piece, frame) || Flow::Tracer.neutral?(piece) || @sanitizers.matches?(piece, frame)
      end

      private def unknown_confidence(piece : Crystal::ASTNode, frame : Flow::Frame) : Confidence?
        return if constant_rooted?(piece) || ignored?(piece) || typed_parameter?(piece, frame) { |restriction, _| Flow::RequestTypes.scalar?(restriction) }

        typed_parameter?(piece, frame) { |restriction, _| text_type?(restriction) } ? Confidence::High : Confidence::Medium
      end

      private def list_finding(piece : Crystal::ASTNode, list : Crystal::Call, frame : Flow::Frame) : Finding
        elements = list_elements(list, frame)
        if elements && untrusted_text?(elements, frame) { |restriction, splat| text_collection?(restriction, splat) }
          Finding.new(piece, LIST_MSG, Confidence::High)
        else
          Finding.new(piece, LIST_MAY_MSG, Confidence::Medium)
        end
      end

      private def list_elements(join : Crystal::Call, frame : Flow::Frame) : Crystal::ASTNode?
        return join.obj if join.block

        mapping_source(join.obj, frame)
      end

      private def mapping_source(node : Crystal::ASTNode?, frame : Flow::Frame, visited : Set(Flow::Binding) = Set(Flow::Binding).new) : Crystal::ASTNode?
        case node
        when Crystal::Call
          node.obj if node.name == MAP
        when Crystal::Var
          binding = frame.lookup(node.name)
          return unless binding && visited.add?(binding)

          binding.assignments.each do |assignment|
            source = mapping_source(assignment.value, assignment.frame, visited)
            return source if source
          end
        end
      end

      private def untrusted_text?(node : Crystal::ASTNode, frame : Flow::Frame, & : Crystal::ASTNode, Bool -> Bool) : Bool
        return true if @request_tracer.origin(node, frame)

        typed_parameter?(node, frame) { |restriction, splat| yield restriction, splat }
      end

      private def safe?(piece : Crystal::ASTNode, frame : Flow::Frame) : Bool
        fixed?(piece, frame) || constant_rooted?(piece) || ignored?(piece)
      end

      private def quote_escaped?(piece : Crystal::ASTNode) : Bool
        return false unless piece.is_a?(Crystal::Call) && piece.name == GSUB

        replaced = piece.args.first?
        case replaced
        when Crystal::StringLiteral then replaced.value == QUOTE
        when Crystal::CharLiteral   then replaced.value == QUOTE_CHAR
        when Crystal::HashLiteral   then replaced.entries.any? { |entry| quote_char?(entry.key) }
        else                             false
        end
      end

      private def quote_char?(node : Crystal::ASTNode) : Bool
        node.is_a?(Crystal::CharLiteral) && node.value == QUOTE_CHAR
      end

      private def fixed_source?(node : Crystal::ASTNode?) : Bool
        constant_rooted?(node) || ignored?(node)
      end

      private def constant_rooted?(node : Crystal::ASTNode?) : Bool
        case node
        when Crystal::Path then true
        when Crystal::Call then node.args.empty? && constant_rooted?(node.obj)
        else                    false
        end
      end

      private def ignored?(node : Crystal::ASTNode?) : Bool
        case node
        when Crystal::Var  then node.name == SELF || node.name.in?(@ignored)
        when Crystal::Call then node.name.in?(@ignored) || ignored?(node.obj)
        else                    false
        end
      end

      private def typed_parameter?(piece : Crystal::ASTNode, frame : Flow::Frame, & : Crystal::ASTNode, Bool -> Bool) : Bool
        method = frame.root.node
        return false unless method.is_a?(Crystal::Def)

        method.args.each_with_index.any? do |arg, index|
          restriction = arg.restriction
          next false unless restriction && yield(restriction, index == method.splat_index)

          !Flow::Tracer.new([Flow::ParamSource.new(arg.name)] of Flow::TaintSource).origin(piece, frame).nil?
        end
      end

      private def text_collection?(restriction : Crystal::ASTNode, splat : Bool) : Bool
        case restriction
        when Crystal::Generic
          exact_name?(restriction.name, TEXT_COLLECTIONS) &&
            restriction.type_vars.size == 1 && text_type?(restriction.type_vars.first)
        when Crystal::Union
          restriction.types.any? { |type| !nil_type?(type) && text_collection?(type, splat) }
        else
          splat && text_type?(restriction)
        end
      end

      private def nil_type?(type : Crystal::ASTNode) : Bool
        exact_name?(type, [NIL_TYPE])
      end

      private def exact_name?(node : Crystal::ASTNode, names : Array(String)) : Bool
        node.is_a?(Crystal::Path) && node.names.size == 1 && node.names.first.in?(names)
      end

      private def text_type?(restriction : Crystal::ASTNode) : Bool
        case restriction
        when Crystal::Path  then exact_name?(restriction, [TEXT_TYPE])
        when Crystal::Union then restriction.types.any? { |type| text_type?(type) }
        else                     false
        end
      end

      private def quoted_list(piece : Crystal::ASTNode, frame : Flow::Frame) : {Crystal::Call, Flow::Frame}?
        return {piece, frame} if piece.is_a?(Crystal::Call) && piece.name == JOIN && quoted_join?(piece, frame)
        return unless piece.is_a?(Crystal::Var)

        assignments = frame.lookup(piece.name).try(&.assignments) || return
        assignments.each do |assignment|
          value = assignment.value
          return {value, assignment.frame} if value.is_a?(Crystal::Call) && value.name == JOIN && quoted_join?(value, assignment.frame)
        end
        nil
      end

      private def quoted_join?(join : Crystal::Call, frame : Flow::Frame) : Bool
        return false if fixed_source?(join.obj)
        return quoted_block?(join.block, frame) if join.block

        quoted_mapping?(join.obj, frame)
      end

      private def quoted_mapping?(node : Crystal::ASTNode?, frame : Flow::Frame, visited : Set(Flow::Binding) = Set(Flow::Binding).new) : Bool
        case node
        when Crystal::Call
          node.name == MAP && !fixed_source?(node.obj) && quoted_block?(node.block, frame)
        when Crystal::Var
          binding = frame.lookup(node.name)
          return false unless binding && visited.add?(binding)

          binding.assignments.any? { |assignment| quoted_mapping?(assignment.value, assignment.frame, visited) }
        else
          false
        end
      end

      private def quoted_block?(block : Crystal::Block?, frame : Flow::Frame) : Bool
        body = block.try(&.body)
        return false unless body.is_a?(Crystal::StringInterpolation)

        parts = body.expressions
        return false unless parts.size == QUOTED_ELEMENT

        opening, element, closing = parts
        opening.is_a?(Crystal::StringLiteral) && opening.value.in?(LIST_BEFORE) &&
          closing.is_a?(Crystal::StringLiteral) && closing.value.in?(LIST_AFTER) &&
          !safe?(element, frame)
      end
    end
  end
end
