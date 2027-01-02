require "../../support/checked_values"
require "../../support/request_data"

module Ameba::Rule::Security
  # A rule that disallows building SQL from interpolated values.
  #
  # A value that is built into the text of a query can change the query.
  #
  # - High: request data goes into a SQL string, or is passed to a method of
  #   the project that builds its parameter into SQL by text.
  # - Medium: the request data went through other calls first, or a value of
  #   unknown origin is put between single quotes or into a list that is quoted
  #   one by one.
  #
  # Request data that is checked against an allow-list or a pattern before the
  # string is reported one level lower. Only interpolated strings are examined:
  # `String.build`, `+` and `%` are not followed. Add the escape helper of your
  # database layer to `ExtraSanitizers`; `IgnoredNames` lists names that hold
  # identifiers.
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
  #   ExtraSanitizers: []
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
      min_confidence :high, as: Confidence
      extra_sanitizers [] of String, as: Array(String)
      ignored_names ["table_name", "table", "tables", "columns", "column"] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    MSG_PIECE       = "Value is quoted by hand inside SQL; bind it as a query parameter"
    MSG_REQUEST     = "Request data is built into SQL by text; bind it as a query parameter"
    MSG_REQUEST_MAY = "Request data may be built into SQL by text; bind it as a query parameter"
    MSG_LIST        = "List is quoted by hand for SQL; bind each element as a query parameter"
    MSG_LIST_MAY    = "List may be quoted by hand for SQL; bind each element as a query parameter"
    MSG_CALL        = "Request data is passed to a method that builds it into SQL by text %s; bind it as a query parameter"
    MSG_CALL_MAY    = "Request data may be passed to a method that builds it into SQL by text %s; bind it as a query parameter"

    SANITIZERS        = %w[escape_literal escape_identifier]
    MIGRATION_FOLDERS = %w[migrations migration migrate]
    HELPER_OPTIONS    = Flow::HelperOptions.new(scalar_parameters: false, excluded_folders: MIGRATION_FOLDERS, hint: Shapes::HINT, node_test: ->(node : Crystal::ASTNode) { Shapes.statement?(node) })

    @[YAML::Field(ignore: true)]
    private getter sanitizer_patterns : Flow::CallPatternSet { Flow::CallPatternSet.from_config(SANITIZERS + extra_sanitizers) }

    @[YAML::Field(ignore: true)]
    private getter request_tracer : Flow::Tracer { Flow::Tracer.new(request_sources, sanitizer_patterns) }

    @[YAML::Field(ignore: true)]
    private getter shapes : Shapes { Shapes.new(sanitizer_patterns, ignored_names) }

    protected def examine(source : Source) : Nil
      return if migration?(source)

      scan = Scan.new(shapes, request_tracer, Support::CheckedValues.new(request_sources, sanitizer_patterns), helper_index(source))
      Flow::Visitor.walk(source.ast, scan)
      scan.findings.each { |finding| report(source, finding.node, finding.message, finding.confidence) }
    end

    protected def helper_index(source : Source) : Flow::HelperIndex
      project_helper_index(source, sanitizer_patterns, HELPER_OPTIONS) { |node, scope| shapes.dangerous(node, scope) }
    end

    private def migration?(source : Source) : Bool
      folder_names(source).any?(&.in?(MIGRATION_FOLDERS))
    end

    private record Finding, node : Crystal::ASTNode, message : String, confidence : Confidence

    private record Piece, node : Crystal::ASTNode, quoted : Bool, statement : Bool, list : {Crystal::Call, AST::Scope}?

    private class Shapes
      SELECT = "select"
      INSERT = "insert"
      INTO   = "into"
      UPDATE = "update"
      SET    = "set"
      DELETE = "delete"
      FROM   = "from"
      WHERE  = "where"
      IN     = "in"
      SHOW   = "show"
      LIKE   = "like"
      VALUES = "values"
      FORMAT = "format"

      INSERT_STATEMENT = /\b#{INSERT}\s+#{INTO}\b/i

      # A column can be called format too: at the end of a line or before one of these words.
      AFTER_COLUMN  = %w[from as is in not like ilike between where and or on join left inner group order having limit union asc desc]
      FORMAT_CLAUSE = /\b#{FORMAT}[ \t]+(?!(?:#{AFTER_COLUMN.join('|')})\b)[A-Za-z]\w*/i

      SQL_PATTERNS = [
        /\b#{SELECT}\b[^']+\b#{FROM}\b/im,
        INSERT_STATEMENT,
        /\b#{UPDATE}\b[^']+\b#{SET}\b/im,
        /\b#{DELETE}\s+#{FROM}\b/i,
        /\b#{WHERE}\b.*[=<>]/im,
        /(?<!-)\b#{IN}\s*\(/i,
        /\b#{SHOW}\s+\w+\s+#{LIKE}\b/i,
        /\b#{VALUES}\s*\(\s*'/i,
      ]

      ESCAPE     = "\\\\(?:u\\{[^}]*\\}|[A-Za-z0-9][0-9A-Fa-f]*)"
      SEPARATOR  = "(?:[\\s\"\\\\]|#{ESCAPE})"
      WORD_START = "(?:(?<![A-Za-z_])|(?<=\\\\[abefnrtv])|(?<=\\\\x[0-9A-Fa-f]{2})|(?<=\\\\u[0-9A-Fa-f]{4}))"
      ANYWHERE   = "[\\s\\S]*?"
      # A page may repeat "show" many times, so each search stops at the next one.
      SHOWN_NAME = "(?:(?!#{SHOW})[\\w\\s\"\\\\{}#])+?"
      HINT_FORMS = [
        "#{SELECT}(?=#{ANYWHERE}#{FROM})",
        "#{INSERT}#{SEPARATOR}+#{INTO}",
        "#{UPDATE}(?=#{ANYWHERE}#{SET})",
        "#{DELETE}#{SEPARATOR}+#{FROM}",
        "#{WHERE}(?=#{ANYWHERE}[=<>])",
        "#{WORD_START}#{IN}#{SEPARATOR}*\\(",
        "#{SHOW}#{SHOWN_NAME}#{LIKE}",
        "#{VALUES}#{SEPARATOR}*\\(#{SEPARATOR}*'",
        "#{LIKE}#{SEPARATOR}+'",
      ]
      HINT = Regex.new("\\A(?=#{ANYWHERE}\\#\\{)(?=#{ANYWHERE}(?:#{HINT_FORMS.join('|')}))", Regex::Options::IGNORE_CASE)

      QUOTE          = "'"
      WILDCARD       = "%"
      LEADING_QUOTE  = /'%?\z/
      TRAILING_QUOTE = /\A%?'/
      MARKUP         = /\A[\s\0]*<(?:[a-z][\w-]*(?::[\w-]+)?[\s\/>\0]|[!\/]|\?[a-z])/i
      LIKE_BEFORE    = /\b(?:where|and|or|on)\s+[\w."`]+\s+(?:not\s+)?i?like\s+'%?\z/i
      SELF           = "self"
      JOIN           = "join"
      MAP            = "map"
      QUOTED_ELEMENT = 3
      LIST_BEFORE    = [QUOTE, QUOTE + WILDCARD]
      LIST_AFTER     = [QUOTE, WILDCARD + QUOTE]

      def self.statement?(node : Crystal::ASTNode) : Bool
        return false unless node.is_a?(Crystal::StringInterpolation)

        text = Flow.text(node.expressions)
        !text.matches?(MARKUP) && SQL_PATTERNS.any?(&.matches?(text))
      end

      def initialize(@sanitizers : Flow::CallPatternSet, @ignored : Array(String))
      end

      def dangerous(node : Crystal::ASTNode, scope : AST::Scope) : Array(Crystal::ASTNode)
        found = Array(Crystal::ASTNode).new
        return found unless node.is_a?(Crystal::StringInterpolation)

        pieces(node, scope).each do |piece|
          found << piece.node if piece.list ? piece.statement : !fixed?(piece.node, scope)
        end
        found
      end

      def pieces(string : Crystal::StringInterpolation, scope : AST::Scope) : Array(Piece)
        statement = sql?(string)
        expressions = string.expressions
        found = Array(Piece).new
        expressions.each_with_index do |piece, index|
          next if piece.is_a?(Crystal::StringLiteral)
          break if statement && data_follows?(expressions, index)

          list = quoted_list(piece, scope)
          quoted = between_quotes?(expressions, index)
          found << Piece.new(piece, quoted, statement, list) if list || statement || (quoted && like_before?(expressions, index))
        end
        found
      end

      def fixed?(piece : Crystal::ASTNode, scope : AST::Scope) : Bool
        Flow.constant?(piece, scope) || Flow::Tracer.neutral?(piece) || @sanitizers.matches?(piece, scope)
      end

      def quoted_join?(join : Crystal::Call, scope : AST::Scope) : Bool
        return false if fixed_source?(join.obj)
        return quoted_block?(join.block, scope) if join.block

        quoted_mapping?(join.obj, scope)
      end

      def constant_rooted?(node : Crystal::ASTNode?) : Bool
        case node
        when Crystal::Path then true
        when Crystal::Call then node.args.empty? && constant_rooted?(node.obj)
        else                    false
        end
      end

      def ignored?(node : Crystal::ASTNode?) : Bool
        case node
        when Crystal::Var  then node.name == SELF || node.name.in?(@ignored)
        when Crystal::Call then node.name.in?(@ignored) || ignored?(node.obj)
        else                    false
        end
      end

      private def sql?(node : Crystal::StringInterpolation) : Bool
        self.class.statement?(node)
      end

      private def data_follows?(expressions : Array(Crystal::ASTNode), index : Int32) : Bool
        text = Flow.text(expressions[0...index])
        text.matches?(INSERT_STATEMENT) && text.matches?(FORMAT_CLAUSE)
      end

      private def like_before?(expressions : Array(Crystal::ASTNode), index : Int32) : Bool
        Flow.text(literals_before(expressions, index)).matches?(LIKE_BEFORE)
      end

      private def literals_before(expressions : Array(Crystal::ASTNode), index : Int32) : Array(Crystal::ASTNode)
        expressions[0...index].reverse.take_while(&.is_a?(Crystal::StringLiteral)).reverse
      end

      private def between_quotes?(expressions : Array(Crystal::ASTNode), index : Int32) : Bool
        after = expressions[(index + 1)..].take_while(&.is_a?(Crystal::StringLiteral))
        Flow.text(literals_before(expressions, index)).matches?(LEADING_QUOTE) && Flow.text(after).matches?(TRAILING_QUOTE)
      end

      private def safe?(piece : Crystal::ASTNode, scope : AST::Scope) : Bool
        fixed?(piece, scope) || constant_rooted?(piece) || ignored?(piece)
      end

      private def fixed_source?(node : Crystal::ASTNode?) : Bool
        constant_rooted?(node) || ignored?(node)
      end

      private def quoted_list(piece : Crystal::ASTNode, scope : AST::Scope) : {Crystal::Call, AST::Scope}?
        return {piece, scope} if piece.is_a?(Crystal::Call) && piece.name == JOIN && quoted_join?(piece, scope)
        return unless piece.is_a?(Crystal::Var)

        scope.assignments(piece.name).each do |assignment|
          value = assignment.value
          return {value, assignment.scope} if value.is_a?(Crystal::Call) && value.name == JOIN && quoted_join?(value, assignment.scope)
        end
        nil
      end

      private def quoted_mapping?(node : Crystal::ASTNode?, scope : AST::Scope, visited : Set(AST::Variable) = Set(AST::Variable).new) : Bool
        case node
        when Crystal::Call
          node.name == MAP && !fixed_source?(node.obj) && quoted_block?(node.block, scope)
        when Crystal::Var
          variable = scope.find_variable(node.name)
          return false unless variable && visited.add?(variable)

          variable.assignments.any? { |assignment| quoted_mapping?(assignment.value, assignment.scope, visited) }
        else
          false
        end
      end

      private def quoted_block?(block : Crystal::Block?, scope : AST::Scope) : Bool
        body = block.try(&.body)
        return false unless body.is_a?(Crystal::StringInterpolation)

        parts = body.expressions
        return false unless parts.size == QUOTED_ELEMENT

        opening, element, closing = parts
        opening.is_a?(Crystal::StringLiteral) && opening.value.in?(LIST_BEFORE) &&
          closing.is_a?(Crystal::StringLiteral) && closing.value.in?(LIST_AFTER) &&
          !safe?(element, scope)
      end
    end

    private class Scan
      include Flow::Listener

      GSUB       = "gsub"
      QUOTE      = "'"
      QUOTE_CHAR = '\''
      JOIN       = "join"
      MAP        = "map"

      @findings = [] of Finding
      @lists = [] of Crystal::Call
      @consumed = Set(UInt64).new

      def initialize(@shapes : Shapes, @request_tracer : Flow::Tracer, @checked_values : Support::CheckedValues, @helpers : Flow::HelperIndex)
      end

      def on_node(node : Crystal::StringInterpolation, scope : AST::Scope) : Nil
        @shapes.pieces(node, scope).each do |piece|
          if found = piece.list
            list, list_scope = found
            @consumed << list.object_id
            @findings << list_finding(piece.node, scope, list, list_scope) if piece.statement
          else
            check_piece(piece.node, scope, piece.quoted)
          end
        end
      end

      def on_node(node : Crystal::Call, scope : AST::Scope) : Nil
        @lists << node if node.name == JOIN && @shapes.quoted_join?(node, scope)
        return if node.args.empty? && !node.named_args.try(&.present?)

        @helpers.reaches(node).each { |reach| check_call(reach, scope) }
      end

      def findings : Array(Finding)
        unconsumed = @lists.reject { |list| @consumed.includes?(list.object_id) }
        @findings + unconsumed.map { |list| Finding.new(list, MSG_LIST, Confidence::Medium) }
      end

      private def check_call(reach : Flow::HelperReach, scope : AST::Scope) : Nil
        found = @request_tracer.reach(reach.argument, scope)
        return unless found

        message = found.direct ? MSG_CALL : MSG_CALL_MAY
        @findings << Finding.new(reach.argument, message % reach.through, request_confidence(found, reach.argument, scope))
      end

      private def check_piece(piece : Crystal::ASTNode, scope : AST::Scope, quoted : Bool) : Nil
        return if @shapes.fixed?(piece, scope)

        reach = @request_tracer.reach(piece, scope)
        return add_finding(piece, MSG_PIECE, unknown_confidence(piece, scope)) if reach.nil? && quoted
        return unless reach

        add_finding(piece, reach.direct ? MSG_REQUEST : MSG_REQUEST_MAY, request_confidence(reach, piece, scope))
      end

      private def add_finding(piece : Crystal::ASTNode, message : String, confidence : Confidence?) : Nil
        return unless confidence

        @findings << Finding.new(piece, message, quote_escaped?(piece) ? lowered(confidence) : confidence)
      end

      private def request_confidence(reach : Flow::Tracer::Reach, value : Crystal::ASTNode, scope : AST::Scope) : Confidence
        confidence = reach.direct ? Confidence::High : Confidence::Medium
        @checked_values.checked?(value, scope, value, scope, reach.direct) ? lowered(confidence) : confidence
      end

      private def lowered(confidence : Confidence) : Confidence
        confidence.lower || confidence
      end

      private def unknown_confidence(piece : Crystal::ASTNode, scope : AST::Scope) : Confidence?
        return if @shapes.constant_rooted?(piece) || @shapes.ignored?(piece) || scalar_parameter?(piece, scope)

        Confidence::Medium
      end

      private def list_finding(piece : Crystal::ASTNode, scope : AST::Scope, list : Crystal::Call, list_scope : AST::Scope) : Finding
        elements = list_elements(list, list_scope)
        return Finding.new(piece, MSG_LIST_MAY, Confidence::Medium) unless elements && @request_tracer.origin(elements, list_scope)

        Finding.new(piece, MSG_LIST, @checked_values.checked?(elements, list_scope, piece, scope, direct: true) ? Confidence::Medium : Confidence::High)
      end

      private def list_elements(join : Crystal::Call, scope : AST::Scope) : Crystal::ASTNode?
        return join.obj if join.block

        mapping_source(join.obj, scope)
      end

      private def mapping_source(node : Crystal::ASTNode?, scope : AST::Scope, visited : Set(AST::Variable) = Set(AST::Variable).new) : Crystal::ASTNode?
        case node
        when Crystal::Call
          node.obj if node.name == MAP
        when Crystal::Var
          variable = scope.find_variable(node.name)
          return unless variable && visited.add?(variable)

          variable.assignments.each do |assignment|
            source = mapping_source(assignment.value, assignment.scope, visited)
            return source if source
          end
        end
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

      private def scalar_parameter?(piece : Crystal::ASTNode, scope : AST::Scope) : Bool
        method = scope.root.node
        return false unless method.is_a?(Crystal::Def)

        method.args.any? do |arg|
          next false unless Flow::RequestTypes.scalar?(arg.restriction)

          !Flow::Tracer.new([Flow::ParamSource.new(arg.name)] of Flow::TaintSource).origin(piece, scope).nil?
        end
      end
    end
  end
end
