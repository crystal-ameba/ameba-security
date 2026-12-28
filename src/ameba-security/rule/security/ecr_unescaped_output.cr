require "../../support/text_fields"

module Ameba::Rule::Security
  # A rule that disallows printing unescaped values in HTML templates.
  #
  # ECR writes `<%= value %>` as it is (the value is only converted with
  # `to_s`), so a value that holds markup or a quote breaks out of the page
  # text or of an attribute. The template has to escape it with `HTML.escape`.
  #
  # The rule is disabled by default, see Accuracy in the README.
  #
  # For example, this is considered invalid:
  #
  # ```
  # <p>Results for <%= params["q"] %></p>
  # <meta name="description" content="<%= user.bio %>">
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # <p>Results for <%= HTML.escape(params["q"]) %></p>
  # <meta name="description" content="<%= HTML.escape(user.bio) %>">
  # ```
  #
  # With default settings the rule reports request data, common text fields
  # inside an attribute or a script block, and a text field read from an object,
  # such as `post.title`, in page text. A local, an instance variable or a call
  # without a receiver that is named like a text field is medium in page text,
  # because it is often a page title or a status text set by the code. So is a
  # text field read through a constant, such as `App.settings.title`. Any other
  # value is medium inside an attribute or a script block and low in page text.
  # A call without arguments on a constant, such as `Settings.name`, is not
  # reported. Neither is `params.page` when the project declares each member
  # `page` as a number or a boolean, such as `property page : Int32`. A
  # dependency or a file in a test, example or sample folder with a member of the
  # same name keeps the finding. A type that exists only in the `spec` folder is
  # not read.
  #
  # The raw path, query and method and the `Host` and `User-Agent` headers of
  # the visitor's own request are medium. Browsers percent-encode the raw path
  # and query, and a link or a form on another site cannot set the request
  # method, `Host` or `User-Agent` freely.
  #
  # `to_json` is not an HTML escape: the result keeps `<`, `>` and `'`, so
  # it has the level of the value it is called on. `HTML.escape` is not
  # enough inside a script block, where an escaped value is reported one level
  # lower. Request data that went through a method the rule cannot see into
  # is reported one level lower, with "may" in the message.
  #
  # The helper names in `EscapeHelpers`, `Sanitizers` and `RouteHelperSuffixes`,
  # the name endings in `SafeNames` and the `TextFieldNames` are common naming
  # conventions, not standard library methods: a project can change them. Only
  # `HTML.escape` and the URL encoders of the standard library are documented.
  #
  # YAML configuration example:
  #
  # ```
  # Security/EcrUnescapedOutput:
  #   Enabled: true
  #   MinConfidence: High
  #   EscapeHelpers: [HTML.escape, h, escape_html]
  #   Sanitizers: [render, rendered, ecr, content_for, yield_content, embed, partial, translate, t, URI.encode_path, URI.encode_path_segment, URI.encode_www_form, HTTP::Params.encode]
  #   RouteHelperSuffixes: [_path, _url]
  #   SafeNames: [id, index, idx, _id, token, _token]
  #   TextFieldNames: [name, title, description, display_name, message, error, flash, comment, bio]
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
  class EcrUnescapedOutput < Base
    include Support::TextFields

    text_field_properties do
      since_version "0.1.0"
      description "Disallows printing unescaped values in HTML templates"
      min_confidence :high, as: Confidence
      enabled false
    end

    MSG        = "Unescaped template output; wrap the value in `HTML.escape`"
    MSG_MAY    = "Template output may hold request data; wrap the value in `HTML.escape`"
    MSG_LOW    = "Template output may need escaping; wrap the value in `HTML.escape` unless it is markup on purpose"
    MSG_SCRIPT = "HTML escaping does not make a value safe in a script block; pass the data in an escaped attribute instead"

    ECR_EXTENSION  = ".ecr"
    HTML_EXTENSION = ".html"
    STRING_BUFFER  = "__str__"
    APPEND_METHOD  = "<<"
    OUTPUT_METHOD  = "to_s"
    MARKUP_PATTERN = /<[a-zA-Z!\/]/
    SCRIPT_TAG     = "script"
    SCRIPT_END     = "</script"
    DOUBLE_QUOTE   = '"'
    SINGLE_QUOTE   = '\''
    TAG_START      = '<'
    TAG_END        = '>'
    CLOSING_SLASH  = '/'

    # A number, a boolean or a time stays one behind these calls, or becomes its own text.
    PLAIN_METHODS = %w[to_s inspect to_json not_nil! abs round floor ceil to_utc to_local to_unix to_rfc3339]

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
        in .tag?, .double_quoted?, .single_quoted? then Context::Attribute
        in .script?                                then Context::Script
        in .text?                                  then Context::Text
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

      record Output, expression : Crystal::ASTNode, confidence : Confidence, message : String

      alias Classifier = Crystal::ASTNode, Flow::Frame, Context -> {Confidence, String}?

      getter outputs = Array(Output).new
      getter? markup = false

      def initialize(&@classifier : Classifier)
        @scanner = HtmlScanner.new
      end

      def on_node(node : Crystal::ASTNode, frame : Flow::Frame) : Nil
        return unless node.is_a?(Crystal::Call)

        if text = literal_text(node)
          @markup ||= MARKUP_PATTERN.matches?(text.scrub)
          @scanner.feed(text)
        elsif expression = output_expression(node)
          record(expression, frame)
        end
      end

      private def record(expression : Crystal::ASTNode, frame : Flow::Frame) : Nil
        finding = @classifier.call(expression, frame, @scanner.context)
        outputs << Output.new(expression, finding[0], finding[1]) if finding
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

    protected def examine(source : Source) : Nil
      return unless source.ecr?

      declarations = declarations(source)
      collector = Collector.new { |expression, frame, context| confidence_for(expression, frame, context, declarations) }
      Flow::Visitor.walk(source.ast, collector)
      return unless html_template?(source.path, collector.markup?)

      collector.outputs.each do |output|
        report(source, output.expression, output.message, output.confidence)
      end
    end

    private def html_template?(path : Path, markup : Bool) : Bool
      stem = path.basename(ECR_EXTENSION)
      return true if stem.ends_with?(HTML_EXTENSION)

      !stem.includes?('.') && markup
    end

    private def confidence_for(expression : Crystal::ASTNode, frame : Flow::Frame, context : Context, declarations : Flow::Declarations) : {Confidence, String}?
      return if declared_number?(expression, frame, declarations)

      script = context.script?
      if request = request_finding(expression, frame, script)
        return {request.confidence, request_message(request)}
      end
      return if html_safe?(expression, frame, script)

      confidence = unknown_confidence(expression, context)
      return {confidence, confidence.low? ? MSG_LOW : MSG} unless script && escaped_for_script?(expression, frame)

      {confidence.lower || Confidence::Low, MSG_SCRIPT}
    end

    # Only for the printed value itself: a template prints any type, so nothing shows that this member is another one.
    private def declared_number?(node : Crystal::ASTNode, frame : Flow::Frame, declarations : Flow::Declarations) : Bool
      return false unless node.is_a?(Crystal::Call) && (receiver = node.obj) && plain_call?(node)
      return node.name.in?(PLAIN_METHODS) && declared_number?(receiver, frame, declarations) unless request_parameters?(receiver, frame)

      types = declarations.member_types(node.name)
      types.present? && types.all? { |type| Flow::RequestTypes.plain_scalar?(type) }
    end

    # `params` or `env.params`. A variable with this name can hold any object.
    private def request_parameters?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless node.is_a?(Crystal::Call) && plain_call?(node)

      receiver = node.obj
      return node.name == PARAMETERS_MEMBER && Flow::Roots.context?(receiver, frame) if receiver

      Flow::Roots.name_kind(node.name) == Flow::Roots::Kind::Parameters
    end

    private def plain_call?(call : Crystal::Call) : Bool
      Flow.argument_values(call).empty? && call.block.nil? && call.block_arg.nil?
    end

    private def request_message(finding : RequestFinding) : String
      return MSG_SCRIPT if finding.escaped

      finding.direct ? MSG : MSG_MAY
    end

    private def unknown_confidence(expression : Crystal::ASTNode, context : Context) : Confidence
      return text_field?(expression) ? Confidence::High : Confidence::Medium unless context.text?
      return Confidence::High if member_text_field?(expression)

      text_field?(expression) ? Confidence::Medium : Confidence::Low
    end
  end
end
