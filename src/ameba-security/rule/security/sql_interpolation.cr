require "../../support/checked_values"
require "../../support/request_data"

module Ameba::Rule::Security
  # A rule that disallows building SQL from interpolated values.
  #
  # Request data that is seen going into a SQL string is reported at any
  # position, quoted or not, with high confidence. A call that passes request
  # data to a method of the same project that builds its parameter into SQL by
  # text is reported at the call, with high confidence when the data is seen
  # directly and with medium confidence when it went through other calls. A
  # call is matched to one method by its receiver and name, up to three
  # methods deep; the project files are read from the project root that
  # Ameba uses. A parameter that is first passed to another method, such as
  # `quoted(name)`, is not followed into the SQL, even when that method
  # belongs to the project. A value of unknown origin is reported with medium
  # confidence, only between single quotes or as an element of a list that is
  # quoted one by one, because only there the code itself builds the literal.
  # With default settings only high confidence is reported; `MinConfidence:
  # Medium` shows the rest. In an insert, the text after a `FORMAT` clause is
  # data, not SQL, and is not reported. A string counts as SQL by its text, not by the
  # call that receives it, and only interpolated strings are examined:
  # `String.build`, `+` and `%` are not followed. Text that starts with a tag
  # is markup, not SQL. Doubling quotes with `gsub` lowers the level by one
  # step, since backslashes may still need escaping.
  #
  # Request data that is checked before the string, in the same method or
  # handler, is reported one level lower: a column name cannot be a query
  # parameter, so an allow-list is the way to accept one. A check is a lookup
  # in a list (`ALLOWED.includes?(sort)`) or a match with a pattern; for a
  # list from the request it is one of them, or a conversion to a number, for
  # each element in `all?`, `any?` or `none?`. Every part that is request data
  # has to be checked. `==`, `empty?` and `starts_with?` do not count, and a
  # condition has to let only the known values reach the string:
  # `halt env, 400 if RESERVED.includes?(name)` lets all others through.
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
      min_confidence :high, as: Confidence
      sanitizers ["escape_literal", "escape_identifier"] of String, as: Array(String)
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

    MIGRATION_FOLDERS = %w[migrations migration migrate]
    HELPER_OPTIONS    = Flow::HelperOptions.new(scalar_parameters: false, excluded_folders: MIGRATION_FOLDERS, hint: Shapes::HINT, node_test: ->(node : Crystal::ASTNode) { Shapes.statement?(node) })

    @[YAML::Field(ignore: true)]
    private getter sanitizer_patterns : Flow::CallPatternSet { Flow::CallPatternSet.from_config(sanitizers) }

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
      project_helper_index(source, sanitizer_patterns, HELPER_OPTIONS) { |node, frame| shapes.dangerous(node, frame) }
    end

    private def migration?(source : Source) : Bool
      folder_names(source).any?(&.in?(MIGRATION_FOLDERS))
    end

    private record Finding, node : Crystal::ASTNode, message : String, confidence : Confidence

    private record Piece, node : Crystal::ASTNode, quoted : Bool, statement : Bool, list : {Crystal::Call, Flow::Frame}?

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

      def dangerous(node : Crystal::ASTNode, frame : Flow::Frame) : Array(Crystal::ASTNode)
        found = Array(Crystal::ASTNode).new
        return found unless node.is_a?(Crystal::StringInterpolation)

        pieces(node, frame).each do |piece|
          found << piece.node if piece.list ? piece.statement : !fixed?(piece.node, frame)
        end
        found
      end

      def pieces(string : Crystal::StringInterpolation, frame : Flow::Frame) : Array(Piece)
        statement = sql?(string)
        expressions = string.expressions
        found = Array(Piece).new
        expressions.each_with_index do |piece, index|
          next if piece.is_a?(Crystal::StringLiteral)
          break if statement && data_follows?(expressions, index)

          list = quoted_list(piece, frame)
          quoted = between_quotes?(expressions, index)
          found << Piece.new(piece, quoted, statement, list) if list || statement || (quoted && like_before?(expressions, index))
        end
        found
      end

      def fixed?(piece : Crystal::ASTNode, frame : Flow::Frame) : Bool
        Flow.constant?(piece, frame) || Flow::Tracer.neutral?(piece) || @sanitizers.matches?(piece, frame)
      end

      def quoted_join?(join : Crystal::Call, frame : Flow::Frame) : Bool
        return false if fixed_source?(join.obj)
        return quoted_block?(join.block, frame) if join.block

        quoted_mapping?(join.obj, frame)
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

      private def safe?(piece : Crystal::ASTNode, frame : Flow::Frame) : Bool
        fixed?(piece, frame) || constant_rooted?(piece) || ignored?(piece)
      end

      private def fixed_source?(node : Crystal::ASTNode?) : Bool
        constant_rooted?(node) || ignored?(node)
      end

      private def quoted_list(piece : Crystal::ASTNode, frame : Flow::Frame) : {Crystal::Call, Flow::Frame}?
        return {piece, frame} if piece.is_a?(Crystal::Call) && piece.name == JOIN && quoted_join?(piece, frame)
        return unless piece.is_a?(Crystal::Var)

        frame.assignments(piece.name).each do |assignment|
          value = assignment.value
          return {value, assignment.frame} if value.is_a?(Crystal::Call) && value.name == JOIN && quoted_join?(value, assignment.frame)
        end
        nil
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

      def on_node(node : Crystal::StringInterpolation, frame : Flow::Frame) : Nil
        @shapes.pieces(node, frame).each do |piece|
          if found = piece.list
            list, list_frame = found
            @consumed << list.object_id
            @findings << list_finding(piece.node, frame, list, list_frame) if piece.statement
          else
            check_piece(piece.node, frame, piece.quoted)
          end
        end
      end

      def on_node(node : Crystal::Call, frame : Flow::Frame) : Nil
        @lists << node if node.name == JOIN && @shapes.quoted_join?(node, frame)
        return if node.args.empty? && !node.named_args.try(&.present?)

        @helpers.reaches(node).each { |reach| check_call(reach, frame) }
      end

      def findings : Array(Finding)
        unconsumed = @lists.reject { |list| @consumed.includes?(list.object_id) }
        @findings + unconsumed.map { |list| Finding.new(list, MSG_LIST, Confidence::Medium) }
      end

      private def check_call(reach : Flow::HelperReach, frame : Flow::Frame) : Nil
        found = @request_tracer.reach(reach.argument, frame)
        return unless found

        message = found.direct ? MSG_CALL : MSG_CALL_MAY
        @findings << Finding.new(reach.argument, message % reach.through, request_confidence(found, reach.argument, frame))
      end

      private def check_piece(piece : Crystal::ASTNode, frame : Flow::Frame, quoted : Bool) : Nil
        return if @shapes.fixed?(piece, frame)

        reach = @request_tracer.reach(piece, frame)
        return add_finding(piece, MSG_PIECE, unknown_confidence(piece, frame)) if reach.nil? && quoted
        return unless reach

        add_finding(piece, reach.direct ? MSG_REQUEST : MSG_REQUEST_MAY, request_confidence(reach, piece, frame))
      end

      private def add_finding(piece : Crystal::ASTNode, message : String, confidence : Confidence?) : Nil
        return unless confidence

        @findings << Finding.new(piece, message, quote_escaped?(piece) ? lowered(confidence) : confidence)
      end

      private def request_confidence(reach : Flow::Tracer::Reach, value : Crystal::ASTNode, frame : Flow::Frame) : Confidence
        confidence = reach.direct ? Confidence::High : Confidence::Medium
        @checked_values.checked?(value, frame, value, frame, reach.direct) ? lowered(confidence) : confidence
      end

      private def lowered(confidence : Confidence) : Confidence
        confidence.lower || confidence
      end

      private def unknown_confidence(piece : Crystal::ASTNode, frame : Flow::Frame) : Confidence?
        return if @shapes.constant_rooted?(piece) || @shapes.ignored?(piece) || scalar_parameter?(piece, frame)

        Confidence::Medium
      end

      private def list_finding(piece : Crystal::ASTNode, frame : Flow::Frame, list : Crystal::Call, list_frame : Flow::Frame) : Finding
        elements = list_elements(list, list_frame)
        return Finding.new(piece, MSG_LIST_MAY, Confidence::Medium) unless elements && @request_tracer.origin(elements, list_frame)

        Finding.new(piece, MSG_LIST, @checked_values.checked?(elements, list_frame, piece, frame, direct: true) ? Confidence::Medium : Confidence::High)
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

      private def scalar_parameter?(piece : Crystal::ASTNode, frame : Flow::Frame) : Bool
        method = frame.root.node
        return false unless method.is_a?(Crystal::Def)

        method.args.any? do |arg|
          next false unless Flow::RequestTypes.scalar?(arg.restriction)

          !Flow::Tracer.new([Flow::ParamSource.new(arg.name)] of Flow::TaintSource).origin(piece, frame).nil?
        end
      end
    end
  end
end
