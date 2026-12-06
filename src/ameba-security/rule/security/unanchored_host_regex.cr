require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows host checks with a pattern that is not anchored.
  #
  # A pattern for one site also matches a longer host that contains it, so the
  # check lets more hosts through than intended. A host check needs an anchor
  # at both ends. In Crystal `^` and `$` anchor the whole string unless the
  # multi-line option is set (`$` still lets one trailing newline through), so
  # `\A` and `\z` are the strict forms.
  #
  # What the pattern is matched against decides the level. A value that is a
  # host or an origin has medium confidence: `URI#host`, `URI#hostname`,
  # `HTTP::Request#hostname`, the `Host`, `Origin` or `Referer` header, or a
  # name from `HostNames` (naming conventions that a project can change).
  # Request data of unknown meaning has low confidence, any other value of
  # unknown meaning is not reported, and a part of the request that is not a
  # host (the path or the query) is never reported. The checks are `=~`,
  # `match`, `match!` and `matches?` (also through `try`), `case` branches and
  # `Regex.new` with a string literal. A pattern built by interpolation or
  # `Regex.union`, and string tests such as `includes?`, are not checked.
  #
  # This is an audit rule and reports nothing by default: set
  # `MinConfidence: Low` to see the reports.
  #
  # For example, this is considered invalid:
  #
  # ```
  # allowed = origin.matches?(/\.example\.com/)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # allowed = origin.matches?(/\Ahttps:\/\/([a-z0-9-]+\.)?example\.com\z/)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/UnanchoredHostRegex:
  #   Enabled: true
  #   MinConfidence: Low
  #   HostNames: [host, hostname, domain, origin, url, uri, referer, referrer, redirect_url, redirect_uri, return_to, callback]
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-777](https://cwe.mitre.org/data/definitions/777.html)
  #
  # Docs: [Regex](https://crystal-lang.org/api/latest/Regex.html), [URI](https://crystal-lang.org/api/latest/URI.html), [HTTP::Request](https://crystal-lang.org/api/latest/HTTP/Request.html), [HTTP::Headers](https://crystal-lang.org/api/latest/HTTP/Headers.html)
  class UnanchoredHostRegex < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows host checks with a pattern that is not anchored"
      host_names %w[host hostname domain origin url uri referer referrer redirect_url redirect_uri return_to callback], as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    HOST_MSG  = "Host check is not anchored, so a longer host can pass; anchor the pattern with `\\A` and `\\z`"
    MAYBE_MSG = "Host pattern may match inside a longer value; anchor it with `\\A` and `\\z`"

    MATCH_CALLS      = %w[matches? match match! =~]
    TRY_METHOD       = "try"
    REGEX_CLASS      = "Regex"
    NEW_METHOD       = "new"
    MULTILINE_OPTION = "MULTILINE"
    HOST_ACCESSORS   = %w[host hostname]
    HOST_HEADERS     = %w[host origin referer]
    HEADER_LOOKUPS   = %w[[] []? fetch get get?]
    INDEX_CALLS      = %w[[] []?]
    NON_HOST_MEMBERS = %w[path resource query query_params body method]
    PASS_THROUGH     = %w[downcase upcase strip chomp to_s not_nil!]
    MAX_HOPS         = 4

    HOST_PATTERN = /\\\.[A-Za-z]{2,}/
    NAMED_HOST   = /[A-Za-z0-9-]\\\.[A-Za-z]{2,}/
    START_ANCHOR = /\\A|(?<!\[)\^/
    END_ANCHOR   = /\\[zZ]|(?<!\\)\$/
    SOLID_START  = /\\A/
    SOLID_END    = /\\[zZ]/

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    private enum Meaning
      Unknown
      Host
      Other
    end

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return check_try(source, node, frame) if node.name == TRY_METHOD
      return unless node.name.in?(MATCH_CALLS)
      return unless operands = operands(node, frame)

      check(source, operands[0], operands[1], frame)
    end

    def test(source, node : Crystal::Case, frame : Flow::Frame)
      return unless subject = node.cond

      node.whens.each do |branch|
        branch.conds.each do |condition|
          check(source, condition, subject, frame) if regex?(condition, frame)
        end
      end
    end

    private def check_try(source : Source, call : Crystal::Call, frame : Flow::Frame) : Nil
      block = call.block
      subject = call.obj
      parameter = block.try(&.args.first?)
      body = block.try(&.body)
      return unless subject && parameter && body.is_a?(Crystal::Call) && body.name.in?(MATCH_CALLS)

      receiver = body.obj
      return unless receiver.is_a?(Crystal::Var) && receiver.name == parameter.name
      return unless regex = body.args.first?

      check(source, regex, subject, frame)
    end

    private def operands(call : Crystal::Call, frame : Flow::Frame) : {Crystal::ASTNode, Crystal::ASTNode}?
      receiver = call.obj
      argument = call.args.first?
      return unless receiver && argument

      if regex?(argument, frame)
        {argument, receiver}
      elsif regex?(receiver, frame)
        {receiver, argument}
      end
    end

    private def regex?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      node.is_a?(Crystal::RegexLiteral) || regex_constructor?(node, frame)
    end

    private def regex_constructor?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
      node.is_a?(Crystal::Call) && node.name == NEW_METHOD && Flow.constant_named?(node.obj, REGEX_CLASS, frame)
    end

    private def check(source : Source, regex : Crystal::ASTNode, value : Crystal::ASTNode, frame : Flow::Frame) : Nil
      return unless pattern = pattern_of(regex)
      return unless confidence = confidence_for(pattern, value, frame)
      return unless unanchored?(pattern, multi_line?(regex))

      report(source, regex, confidence.medium? ? HOST_MSG : MAYBE_MSG, confidence)
    end

    private def pattern_of(regex : Crystal::ASTNode) : String?
      literal = case regex
                when Crystal::RegexLiteral then regex.value
                when Crystal::Call         then regex.args.first?
                end
      literal.value if literal.is_a?(Crystal::StringLiteral)
    end

    private def multi_line?(regex : Crystal::ASTNode) : Bool
      case regex
      when Crystal::RegexLiteral then regex.options.multiline?
      when Crystal::Call         then regex.args[1]?.to_s.includes?(MULTILINE_OPTION)
      else                            false
      end
    end

    private def confidence_for(pattern : String, value : Crystal::ASTNode, frame : Flow::Frame) : Confidence?
      case meaning(value, frame, MAX_HOPS)
      in .host?    then Confidence::Medium if HOST_PATTERN.matches?(pattern)
      in .unknown? then traced_confidence(tracer, value, frame, Confidence::Low) if NAMED_HOST.matches?(pattern)
      in .other?   then nil
      end
    end

    private def meaning(node : Crystal::ASTNode, frame : Flow::Frame, budget : Int32) : Meaning
      case node
      when Crystal::Var         then variable_meaning(node, frame, budget)
      when Crystal::InstanceVar then named_meaning(node.name.lstrip('@'))
      when Crystal::Cast        then meaning(node.obj, frame, budget)
      when Crystal::Or          then first_known(meaning(node.left, frame, budget), meaning(node.right, frame, budget))
      when Crystal::Call        then call_meaning(node, frame, budget)
      else                           Meaning::Unknown
      end
    end

    private def variable_meaning(var : Crystal::Var, frame : Flow::Frame, budget : Int32) : Meaning
      named = named_meaning(var.name)
      return named unless named.unknown? && budget > 0

      assignments = frame.lookup(var.name).try(&.assignments)
      return Meaning::Unknown if assignments.nil? || assignments.empty?

      meanings = assignments.map { |assignment| meaning(assignment.value, assignment.frame, budget - 1) }
      meanings.uniq!
      meanings.size == 1 ? meanings.first : Meaning::Unknown
    end

    private def call_meaning(call : Crystal::Call, frame : Flow::Frame, budget : Int32) : Meaning
      receiver = call.obj
      return meaning(receiver, frame, budget) if receiver && call.name.in?(PASS_THROUGH)
      return Meaning::Host if receiver && call.name.in?(HOST_ACCESSORS)
      return indexed_meaning(call) if receiver && call.name.in?(HEADER_LOOKUPS)
      return Meaning::Other if receiver && call.name.in?(NON_HOST_MEMBERS) && Flow::Roots.request?(receiver, frame)

      named_meaning(call.name)
    end

    private def indexed_meaning(call : Crystal::Call) : Meaning
      key = call.args.first?
      name = case key
             when Crystal::StringLiteral then normalize(key.value)
             when Crystal::SymbolLiteral then normalize(key.value)
             end
      return named_meaning(call.name) unless name && (call.name.in?(INDEX_CALLS) || call.name.in?(HEADER_LOOKUPS))

      name.in?(HOST_HEADERS) || host_names.includes?(name) ? Meaning::Host : Meaning::Unknown
    end

    private def named_meaning(name : String) : Meaning
      host_names.includes?(normalize(name)) ? Meaning::Host : Meaning::Unknown
    end

    private def first_known(left : Meaning, right : Meaning) : Meaning
      left.unknown? ? right : left
    end

    private def unanchored?(pattern : String, multi_line : Bool) : Bool
      !(anchored_start?(pattern, multi_line) && anchored_end?(pattern, multi_line))
    end

    private def anchored_end?(pattern : String, multi_line : Bool) : Bool
      (multi_line ? SOLID_END : END_ANCHOR).matches?(pattern)
    end

    private def anchored_start?(pattern : String, multi_line : Bool) : Bool
      (multi_line ? SOLID_START : START_ANCHOR).matches?(pattern)
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource)
    end

    private def normalize(name : String) : String
      name.downcase.tr("-", "_")
    end
  end
end
