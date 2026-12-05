module Ameba::Rule::Security
  # A rule that disallows printing unescaped values in HTML templates.
  #
  # ECR never escapes output: `<%= value %>` writes the value as it is. A
  # value that holds markup or a quote breaks out of the page text or of an
  # attribute, so the template has to escape it on output.
  #
  # For example, this is considered invalid:
  #
  # ```
  # <h1><%= user.name %></h1>
  # <meta name="description" content="<%= user.bio %>">
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # <h1><%= HTML.escape(user.name) %></h1>
  # <meta name="description" content="<%= HTML.escape(user.bio) %>">
  # ```
  #
  # Request data, and common text fields such as `name` or `title` inside an
  # attribute or a script block, are reported with high confidence. Other
  # values inside an attribute or a script block, and common text fields in
  # page text, are medium. Any other value is low.
  #
  # YAML configuration example:
  #
  # ```
  # Security/EcrUnescapedOutput:
  #   Enabled: true
  #   MinConfidence: High
  #   EscapeHelpers: [HTML.escape, h, escape_html, sanitize]
  #   SafeHelpers: [render, rendered, ecr, content_for, yield_content, embed, partial, translate, t]
  #   TextFieldNames: [name, title, description, display_name, message, error, flash, comment, bio]
  # ```
  class EcrUnescapedOutput < Base
    properties do
      since_version "0.1.0"
      description "Disallows printing unescaped values in HTML templates"
      escape_helpers ["HTML.escape", "h", "escape_html", "sanitize"] of String, as: Array(String)
      safe_helpers ["render", "rendered", "ecr", "content_for", "yield_content", "embed", "partial", "translate", "t"] of String, as: Array(String)
      text_field_names ["name", "title", "description", "display_name", "message", "error", "flash", "comment", "bio"] of String, as: Array(String)
    end

    MSG     = "Unescaped template output; wrap the value in `HTML.escape`"
    MSG_LOW = "Template output may need escaping; wrap the value in `HTML.escape` unless it is markup on purpose"

    ECR_EXTENSION    = ".ecr"
    HTML_EXTENSION   = ".html"
    URL_SUFFIXES     = %w[_path _url]
    URL_ENCODERS     = %w[URI.encode_path URI.encode_path_segment URI.encode_www_form HTTP::Params.encode]
    PASS_THROUGH     = %w[to_s not_nil!]
    NUMERIC_NAMES    = %w[id index idx]
    ENCODED_MEMBERS  = %w[query path full_path resource]
    ID_SUFFIX        = "_id"
    PREDICATE_SUFFIX = "?"
    JSON_METHODS     = %w[to_json to_pretty_json]
    INDEX_METHOD     = "[]"
    SOURCES          = [Flow::RequestSource.new] of Flow::TaintSource
    STRING_BUFFER    = "__str__"
    APPEND_METHOD    = "<<"
    OUTPUT_METHOD    = "to_s"
    MARKUP_PATTERN   = /<[a-zA-Z!\/]/
    SCRIPT_TAG       = "script"
    SCRIPT_END       = "</script"
    DOUBLE_QUOTE     = '"'
    SINGLE_QUOTE     = '\''
    TAG_START        = '<'
    TAG_END          = '>'
    CLOSING_SLASH    = '/'

    enum Context
      Text
      Attribute
      Script
    end

    private class HtmlScanner
      private enum State
        Text
        Tag
        DoubleQuoted
        SingleQuoted
        Script
      end

      @chars = Array(Char).new
      @position = 0
      @state = State::Text
      @script_tag = false

      def feed(text : String) : Nil
        text.each_char { |char| @chars << char }
        scan
      end

      def context : Context
        case @state
        in .double_quoted?, .single_quoted? then Context::Attribute
        in .script?                         then Context::Script
        in .text?, .tag?                    then Context::Text
        end
      end

      private def scan : Nil
        while @position < @chars.size
          advance(@chars[@position])
          @position += 1
        end
      end

      private def advance(char : Char) : Nil
        case @state
        in .text?          then open_tag(char)
        in .tag?           then in_tag(char)
        in .double_quoted? then @state = State::Tag if char == DOUBLE_QUOTE
        in .single_quoted? then @state = State::Tag if char == SINGLE_QUOTE
        in .script?        then close_script
        end
      end

      private def open_tag(char : Char) : Nil
        return unless char == TAG_START

        following = @chars[@position + 1]?
        return unless following && (following.ascii_letter? || following == CLOSING_SLASH)

        @script_tag = following != CLOSING_SLASH && matches_at?(@position + 1, SCRIPT_TAG) && !@chars[@position + 1 + SCRIPT_TAG.size]?.try(&.ascii_alphanumeric?)
        @state = State::Tag
      end

      private def in_tag(char : Char) : Nil
        case char
        when DOUBLE_QUOTE then @state = State::DoubleQuoted
        when SINGLE_QUOTE then @state = State::SingleQuoted
        when TAG_END      then @state = @script_tag ? State::Script : State::Text
        end
      end

      private def close_script : Nil
        return unless matches_at?(@position, SCRIPT_END)

        @script_tag = false
        @state = State::Tag
      end

      private def matches_at?(start : Int32, word : String) : Bool
        word.each_char.with_index.all? { |char, offset| @chars[start + offset]?.try(&.downcase) == char }
      end
    end

    private class Collector
      include Flow::Listener

      record Output, expression : Crystal::ASTNode, confidence : Confidence

      alias Classifier = Crystal::ASTNode, Flow::Frame, Context -> Confidence?

      getter outputs = Array(Output).new
      getter? markup = false

      def initialize(&@classifier : Classifier)
        @scanner = HtmlScanner.new
      end

      def on_node(node : Crystal::ASTNode, frame : Flow::Frame) : Nil
        return unless node.is_a?(Crystal::Call)

        if text = literal_text(node)
          @markup ||= MARKUP_PATTERN.matches?(text)
          @scanner.feed(text)
        elsif expression = output_expression(node)
          record(expression, frame)
        end
      end

      private def record(expression : Crystal::ASTNode, frame : Flow::Frame) : Nil
        confidence = @classifier.call(expression, frame, @scanner.context)
        outputs << Output.new(expression, confidence) if confidence
      end

      private def literal_text(call : Crystal::Call) : String?
        return unless call.name == APPEND_METHOD && buffer?(call.obj)

        literal = call.args.first?
        literal.value if literal.is_a?(Crystal::StringLiteral)
      end

      private def output_expression(call : Crystal::Call) : Crystal::ASTNode?
        return unless call.name == OUTPUT_METHOD && buffer?(call.args.first?)

        unwrap(call.obj)
      end

      private def buffer?(node : Crystal::ASTNode?) : Bool
        node.is_a?(Crystal::Call) && node.name == STRING_BUFFER && node.obj.nil?
      end

      private def unwrap(node : Crystal::ASTNode?) : Crystal::ASTNode?
        return node unless node.is_a?(Crystal::Expressions) && node.expressions.size == 1

        unwrap(node.expressions.first)
      end
    end

    @[YAML::Field(ignore: true)]
    @helper_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    protected def examine(source : Source) : Nil
      return unless source.ecr?

      collector = Collector.new { |expression, frame, context| confidence_for(expression, frame, context) }
      Flow::Visitor.walk(source.ast, collector)
      return unless html_template?(source.path, collector.markup?)

      collector.outputs.each do |output|
        report(source, output.expression, message_for(output.confidence), output.confidence)
      end
    end

    private def html_template?(path : String, markup : Bool) : Bool
      stem = File.basename(path, ECR_EXTENSION)
      return true if stem.ends_with?(HTML_EXTENSION)

      !stem.includes?('.') && markup
    end

    private def message_for(confidence : Confidence) : String
      confidence.low? ? MSG_LOW : MSG
    end

    private def confidence_for(expression : Crystal::ASTNode, frame : Flow::Frame, context : Context) : Confidence?
      return Confidence::High if request_data?(expression, frame)
      return if safe?(expression, frame, context, Set(Flow::Binding).new)

      stored_text = text_field?(expression)
      return stored_text ? Confidence::Medium : Confidence::Low if context.text?

      stored_text ? Confidence::High : Confidence::Medium
    end

    private def safe?(node : Crystal::ASTNode, frame : Flow::Frame, context : Context, visited : Set(Flow::Binding)) : Bool
      return true if neutral_value?(node, frame)

      case node
      when Crystal::Expressions then node.expressions.last?.try { |last| safe?(last, frame, context, visited) } || false
      when Crystal::If          then [node.then, node.else].all? { |branch| safe?(branch, frame, context, visited) }
      when Crystal::Call        then safe_call_result?(node, frame, context, visited)
      when Crystal::Var         then safe_variable?(node, frame, context, visited)
      else                           false
      end
    end

    private def neutral_value?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return true if safe_call?(node) || Flow.constant?(node, frame) || Flow::Tracer.neutral?(node)

      numeric_name?(node) || predicate?(node) || constant_lookup?(node, frame)
    end

    private def safe_call_result?(call : Crystal::Call, frame : Flow::Frame, context : Context, visited : Set(Flow::Binding)) : Bool
      return true if safe_json?(call, context)

      obj = call.obj
      !obj.nil? && pass_through?(call) && safe?(obj, frame, context, visited)
    end

    private def safe_variable?(var : Crystal::Var, frame : Flow::Frame, context : Context, visited : Set(Flow::Binding)) : Bool
      binding = frame.lookup(var.name)
      return false unless binding && binding.kind.local? && visited.add?(binding)
      return false if binding.assignments.empty?

      binding.assignments.all? { |assignment| safe?(assignment.value, assignment.frame, context, visited) }
    end

    private def safe_call?(node : Crystal::ASTNode) : Bool
      return false unless node.is_a?(Crystal::Call)

      helper_patterns.matches?(node) || URL_SUFFIXES.any? { |suffix| node.name.ends_with?(suffix) }
    end

    private def request_data?(expression : Crystal::ASTNode, frame : Flow::Frame) : Bool
      origin = tracer.origin(expression, frame)
      !origin.nil? && !final_name(origin).in?(ENCODED_MEMBERS)
    end

    private def numeric_name?(node : Crystal::ASTNode) : Bool
      name = final_name(node)
      !name.nil? && (name.in?(NUMERIC_NAMES) || name.ends_with?(ID_SUFFIX))
    end

    private def predicate?(node : Crystal::ASTNode) : Bool
      node.is_a?(Crystal::Call) && node.name.ends_with?(PREDICATE_SUFFIX)
    end

    private def constant_lookup?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      node.is_a?(Crystal::Call) && node.obj.is_a?(Crystal::Path) && node.args.all? { |argument| Flow.constant?(argument, frame) }
    end

    private def safe_json?(call : Crystal::Call, context : Context) : Bool
      call.name.in?(JSON_METHODS) && !context.script?
    end

    private def pass_through?(call : Crystal::Call) : Bool
      call.name.in?(PASS_THROUGH) && !call.obj.nil?
    end

    private def text_field?(expression : Crystal::ASTNode) : Bool
      final_name(expression).try(&.in?(text_field_names)) || false
    end

    private def final_name(node : Crystal::ASTNode) : String?
      case node
      when Crystal::Var         then node.name
      when Crystal::InstanceVar then node.name.lchop('@')
      when Crystal::Call        then call_name(node)
      end
    end

    private def call_name(call : Crystal::Call) : String?
      key = call.args.first?
      return key.value if call.name == INDEX_METHOD && key.is_a?(Crystal::StringLiteral)

      obj = call.obj
      return final_name(obj) if pass_through?(call) && obj

      call.name
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new(SOURCES, helper_patterns)
    end

    private def helper_patterns : Flow::CallPatternSet
      @helper_patterns ||= Flow::CallPatternSet.from_config(escape_helpers + safe_helpers, URL_ENCODERS)
    end
  end
end
