module Ameba::Rule::Security
  # A rule that disallows cookies that are created without `secure` or `http_only`.
  #
  # Without `http_only` a script on the page can read the cookie. Without
  # `secure` the browser also sends it over plain HTTP. A flag given as a
  # variable or a call counts as set. A cookie whose name is a string literal
  # with a sensitive word in it has medium confidence, any other cookie has
  # low confidence, so this rule reports nothing by default and serves as an
  # audit rule. A cookie with an empty value only clears an old cookie and is not reported.
  #
  # For example, this is considered invalid:
  #
  # ```
  # HTTP::Cookie.new("session_id", id)
  # HTTP::Cookie.new("session_id", id, secure: true, http_only: false)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # HTTP::Cookie.new("session_id", id, secure: true, http_only: true)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/CookieWithoutSecurityFlags:
  #   Enabled: true
  #   MinConfidence: Medium
  #   SensitiveNames: [session, sid, token, auth, remember, jwt]
  # ```
  #
  # References: [CWE-614](https://cwe.mitre.org/data/definitions/614.html), [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html)
  class CookieWithoutSecurityFlags < Base
    properties do
      since_version "0.1.0"
      description "Disallows cookies that are created without secure or http_only"
      sensitive_names %w[session sid token auth remember jwt], as: Array(String)
    end

    MSG_SENSITIVE = "Session cookie is created without %s; pass `secure: true` and `http_only: true`"
    MSG_OTHER     = "Cookie is created without %s; set `secure` and `http_only` unless a script must read the cookie"

    COOKIE_CONSTRUCTOR = Flow::CallPattern.parse("HTTP::Cookie.new")
    NAME_ARGUMENT      = "name"
    NAME_POSITION      = 0
    VALUE_ARGUMENT     = "value"
    VALUE_POSITION     = 1
    FLAG_POSITIONS     = {"secure" => 5, "http_only" => 6}

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless COOKIE_CONSTRUCTOR.matches?(node)
      return if unknown_arguments?(node) || clearing?(node)

      missing = FLAG_POSITIONS.keys.select { |flag| unset?(node, flag) }
      return if missing.empty?

      if sensitive?(node)
        report(source, node, MSG_SENSITIVE % flag_list(missing), Confidence::Medium)
      else
        report(source, node, MSG_OTHER % flag_list(missing), Confidence::Low)
      end
    end

    private def unknown_arguments?(call : Crystal::Call) : Bool
      call.args.any?(Crystal::Splat) || call.named_args.try(&.any?(Crystal::DoubleSplat)) || false
    end

    private def clearing?(call : Crystal::Call) : Bool
      value = argument(call, VALUE_ARGUMENT, VALUE_POSITION)
      value.is_a?(Crystal::StringLiteral) && value.value.empty?
    end

    private def unset?(call : Crystal::Call, flag : String) : Bool
      value = flag_value(call, flag)
      value.nil? || (value.is_a?(Crystal::BoolLiteral) && !value.value)
    end

    private def flag_value(call : Crystal::Call, flag : String) : Crystal::ASTNode?
      argument(call, flag, FLAG_POSITIONS[flag])
    end

    private def argument(call : Crystal::Call, name : String, position : Int32) : Crystal::ASTNode?
      call.named_args.try(&.find { |arg| arg.name == name }).try(&.value) || call.args[position]?
    end

    private def sensitive?(call : Crystal::Call) : Bool
      name = argument(call, NAME_ARGUMENT, NAME_POSITION)
      return false unless name.is_a?(Crystal::StringLiteral)

      lowered = name.value.downcase
      sensitive_names.any? { |word| lowered.includes?(word.downcase) }
    end

    private def flag_list(missing : Array(String)) : String
      missing.join(" and ") { |flag| "`#{flag}`" }
    end
  end
end
