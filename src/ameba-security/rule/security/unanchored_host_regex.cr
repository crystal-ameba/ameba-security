require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows host checks with a pattern that is not anchored.
  #
  # A pattern for one site also matches a longer host that contains it, so the
  # check lets more hosts through than intended. In Crystal `^` and `$` anchor
  # the whole string unless the multi-line option is set. The pattern is
  # reported when it names a host (an escaped dot followed by a name), has no
  # end anchor, and is matched against request data or a value with a host
  # name such as `host` or `origin`. A value that holds a whole address also
  # needs a start anchor. Only request data is reported at medium level.
  #
  # This is an audit rule and reports nothing by default.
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
  #   MinConfidence: Medium
  #   HostNames: [host, hostname, domain, origin, url, uri, referer, referrer, redirect_url, return_to, callback]
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-777](https://cwe.mitre.org/data/definitions/777.html)
  class UnanchoredHostRegex < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows host checks with a pattern that is not anchored"
      host_names %w[host hostname domain origin url uri referer referrer redirect_url return_to callback], as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    REQUEST_MSG = "Host check on request data is not anchored, so a longer host can pass; anchor the pattern with `\\A` and `\\z`"
    NAME_MSG    = "Host pattern may match inside a longer value; anchor it with `\\A` and `\\z`"

    MATCH_CALLS         = %w[matches? match =~]
    WHOLE_ADDRESS_NAMES = %w[url uri referer referrer redirect_url redirect_uri return_to callback origin]
    PASS_THROUGH        = %w[downcase upcase strip chomp to_s not_nil!]
    INDEX_CALL          = "[]"

    HOST_PATTERN = /\\\.[A-Za-z]{2,}/
    START_ANCHOR = /\\A|(?<!\[)\^/
    END_ANCHOR   = /\\[zZ]|(?<!\\)\$/
    SOLID_START  = /\\A/
    SOLID_END    = /\\[zZ]/

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless MATCH_CALLS.includes?(node.name)
      return unless operands = operands(node)

      check(source, operands[0], operands[1], frame)
    end

    def test(source, node : Crystal::Case, frame : Flow::Frame)
      return unless subject = node.cond

      node.whens.each do |branch|
        branch.conds.each do |condition|
          check(source, condition, subject, frame) if condition.is_a?(Crystal::RegexLiteral)
        end
      end
    end

    private def operands(call : Crystal::Call) : {Crystal::RegexLiteral, Crystal::ASTNode}?
      receiver = call.obj
      argument = call.args.first?
      return unless receiver && argument

      if argument.is_a?(Crystal::RegexLiteral)
        {argument, receiver}
      elsif receiver.is_a?(Crystal::RegexLiteral)
        {receiver, argument}
      end
    end

    private def check(source : Source, regex : Crystal::ASTNode, value : Crystal::ASTNode, frame : Flow::Frame) : Nil
      return unless regex.is_a?(Crystal::RegexLiteral)
      return unless pattern = pattern_of(regex)
      return unless HOST_PATTERN.matches?(pattern)
      return unless confidence = confidence_for(value, frame)
      return unless unanchored?(pattern, regex, whole_address?(value))

      report(source, regex, confidence.medium? ? REQUEST_MSG : NAME_MSG, confidence)
    end

    private def pattern_of(regex : Crystal::RegexLiteral) : String?
      value = regex.value
      value.value if value.is_a?(Crystal::StringLiteral)
    end

    private def confidence_for(value : Crystal::ASTNode, frame : Flow::Frame) : Confidence?
      return Confidence::Medium if tracer.origin(value, frame)

      Confidence::Low if host_named?(value)
    end

    private def host_named?(value : Crystal::ASTNode) : Bool
      name = final_name(value)
      !name.nil? && host_names.includes?(name)
    end

    private def whole_address?(value : Crystal::ASTNode) : Bool
      name = final_name(value)
      !name.nil? && WHOLE_ADDRESS_NAMES.includes?(name)
    end

    private def unanchored?(pattern : String, regex : Crystal::RegexLiteral, whole_address : Bool) : Bool
      multi_line = regex.options.multiline?
      return true unless anchored_end?(pattern, multi_line)

      whole_address && !anchored_start?(pattern, multi_line)
    end

    private def anchored_end?(pattern : String, multi_line : Bool) : Bool
      (multi_line ? SOLID_END : END_ANCHOR).matches?(pattern)
    end

    private def anchored_start?(pattern : String, multi_line : Bool) : Bool
      (multi_line ? SOLID_START : START_ANCHOR).matches?(pattern)
    end

    private def final_name(node : Crystal::ASTNode) : String?
      case node
      when Crystal::Var         then normalize(node.name)
      when Crystal::InstanceVar then normalize(node.name.lstrip('@'))
      when Crystal::Cast        then final_name(node.obj)
      when Crystal::Call        then call_name(node)
      end
    end

    private def call_name(call : Crystal::Call) : String?
      receiver = call.obj
      return indexed_name(call) if call.name == INDEX_CALL
      return final_name(receiver) if receiver && call.name.in?(PASS_THROUGH)

      normalize(call.name)
    end

    private def indexed_name(call : Crystal::Call) : String?
      key = call.args.first?
      case key
      when Crystal::StringLiteral then normalize(key.value)
      when Crystal::SymbolLiteral then normalize(key.value)
      end
    end

    private def normalize(name : String) : String
      name.downcase.tr("-", "_")
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource)
    end
  end
end
