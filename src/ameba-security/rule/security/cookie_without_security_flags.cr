module Ameba::Rule::Security
  # A rule that disallows cookies that are created without `secure` or `http_only`.
  #
  # Without `http_only` a script on the page can read the cookie. Without
  # `secure` the browser also sends it over plain HTTP. A flag given as a
  # variable or a call counts as set, and so does `secure=` or `http_only=`
  # on the variable that holds the cookie. `HTTP::Cookie.new` and
  # `response.cookies["name"] = "value"` (which makes a cookie without flags) are checked. A cookie whose name is
  # a string literal, or a constant that holds one, with a sensitive word in it
  # has medium confidence, any other cookie has low confidence. This is an
  # audit rule and is disabled by default. Once enabled it reports cookies with
  # sensitive names; set `MinConfidence: Low` for all cookies. A cookie with an
  # empty value only clears an old cookie and is not reported. A raw `Set-Cookie`
  # header string is not checked. A sensitive name of up to three letters has to
  # end a word of the cookie name: `sid` matches `connect.sid`, not `sidebar`. A
  # cookie that a client puts in its own request (`request.cookies << cookie`,
  # `add_request_headers`, `to_cookie_header`) is not reported.
  #
  # For example, this is considered invalid:
  #
  # ```
  # HTTP::Cookie.new("session_id", id)
  # HTTP::Cookie.new("session_id", id, secure: true, http_only: false)
  # response.cookies["session_id"] = id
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
  #   MinConfidence: Low
  #   SensitiveNames: [session, sid, token, auth, remember, jwt]
  # ```
  #
  # The sensitive names are naming conventions that a project can change.
  #
  # References: [CWE-614](https://cwe.mitre.org/data/definitions/614.html), [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html)
  class CookieWithoutSecurityFlags < Base
    properties do
      since_version "0.1.0"
      description "Disallows cookies that are created without secure or http_only"
      min_confidence :medium, as: Confidence
      enabled false
      sensitive_names %w[session sid token auth remember jwt], as: Array(String)
    end

    MSG_SENSITIVE = "Session cookie is created without %s; pass `secure: true` and `http_only: true`"
    MSG_OTHER     = "Cookie is created without %s; set `secure` and `http_only` unless a script must read the cookie"

    COOKIE_CONSTRUCTOR = Flow::CallPattern.parse("HTTP::Cookie.new")
    COOKIE_TYPE        = "HTTP::Cookie"
    COOKIES            = "cookies"
    STORE              = "[]="
    NEW                = "new"
    NAME_ARGUMENT      = "name"
    NAME_POSITION      = 0
    VALUE_ARGUMENT     = "value"
    VALUE_POSITION     = 1
    FLAG_POSITIONS     = {"secure" => 5, "http_only" => 6}
    SETTER_SUFFIX      = "="
    APPEND             = "<<"
    REQUEST_WRITERS    = %w[add_request_headers to_cookie_header]
    MIN_INFIX_SIZE     = 4
    MAX_DEPTH          = 8

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      if COOKIE_CONSTRUCTOR.matches?(node, frame)
        check_constructor(source, node, frame)
      elsif response_store?(node, frame)
        check_store(source, node, frame)
      end
    end

    private def check_constructor(source : Source, call : Crystal::Call, frame : Flow::Frame) : Nil
      return if unknown_arguments?(call) || clearing?(call) || sent_in_request?(call, frame)

      missing = FLAG_POSITIONS.keys.select { |flag| unset?(call, flag) }
      missing -= flags_set_later(frame) if frame.enclosing.last?.is_a?(Crystal::Assign)
      report_missing(source, call, missing, argument(call, NAME_ARGUMENT, NAME_POSITION), frame)
    end

    private def check_store(source : Source, call : Crystal::Call, frame : Flow::Frame) : Nil
      value = call.args[1]
      return if empty_text?(value) || cookie_object?(value, frame, 0)

      report_missing(source, call, FLAG_POSITIONS.keys, call.args[0], frame)
    end

    private def report_missing(source : Source, call : Crystal::Call, missing : Array(String), name : Crystal::ASTNode?, frame : Flow::Frame) : Nil
      return if missing.empty?

      if sensitive?(name, frame)
        report(source, call, MSG_SENSITIVE % flag_list(missing), Confidence::Medium)
      else
        report(source, call, MSG_OTHER % flag_list(missing), Confidence::Low)
      end
    end

    private def response_store?(call : Crystal::Call, frame : Flow::Frame) : Bool
      store = call.obj
      return false unless call.name == STORE && call.args.size == 2 && store.is_a?(Crystal::Call) && store.name == COOKIES

      owner = store.obj
      !owner.nil? && Flow::Roots.response?(owner, frame)
    end

    # A cookie in a request is one the program sends as a client, so the flags do not apply.
    private def sent_in_request?(call : Crystal::Call, frame : Flow::Frame) : Bool
      parents = frame.enclosing
      holder = parents.last?
      holder = parents[-2]? if holder.is_a?(Crystal::ArrayLiteral)

      case holder
      when Crystal::Call   then request_jar?(holder.obj, frame) && holder.name.in?(APPEND, STORE) || holder.name.in?(REQUEST_WRITERS)
      when Crystal::Assign then written_to_request?(holder.target.to_s, frame)
      else                      false
      end
    end

    private def request_jar?(node : Crystal::ASTNode?, frame : Flow::Frame) : Bool
      return false unless node.is_a?(Crystal::Call) && node.name == COOKIES

      owner = node.obj
      !owner.nil? && Flow::Roots.request?(owner, frame)
    end

    private def written_to_request?(variable : String, frame : Flow::Frame) : Bool
      Flow::NodeFinder.found_in?(frame.unit.node) do |node|
        node.is_a?(Crystal::Call) && node.name.in?(REQUEST_WRITERS) && node.obj.to_s == variable
      end
    end

    private def cookie_object?(value : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH

      case value
      when Crystal::Call
        value.name == NEW && Flow.constant_named?(value.obj, COOKIE_TYPE, frame)
      when Crystal::Var
        assignments = frame.assignments(value.name)
        !assignments.empty? && assignments.all? { |assignment| cookie_object?(assignment.value, assignment.frame, depth + 1) }
      else
        false
      end
    end

    private def flags_set_later(frame : Flow::Frame) : Array(String)
      assign = frame.enclosing.last?
      return Array(String).new unless assign.is_a?(Crystal::Assign)

      finder = SetterFinder.new(assign.target.to_s)
      frame.unit.node.accept(finder)
      finder.flags
    end

    private def unknown_arguments?(call : Crystal::Call) : Bool
      call.args.any?(Crystal::Splat) || call.named_args.try(&.any?(Crystal::DoubleSplat)) || false
    end

    private def clearing?(call : Crystal::Call) : Bool
      empty_text?(argument(call, VALUE_ARGUMENT, VALUE_POSITION))
    end

    private def empty_text?(value : Crystal::ASTNode?) : Bool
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

    private def sensitive?(name : Crystal::ASTNode?, frame : Flow::Frame) : Bool
      return false unless name
      resolved = frame.constants.resolve(name)
      return false unless resolved.is_a?(Crystal::StringLiteral)

      lowered = resolved.value.downcase
      words = Support::SecretNames.words(resolved.value)
      sensitive_names.map(&.downcase).any? do |entry|
        entry.size < MIN_INFIX_SIZE ? words.any?(&.ends_with?(entry)) : lowered.includes?(entry)
      end
    end

    private def flag_list(missing : Array(String)) : String
      missing.join(" and ") { |flag| "`#{flag}`" }
    end

    private class SetterFinder < Crystal::Visitor
      getter flags = Array(String).new

      def initialize(@variable : String)
      end

      def visit(node : Crystal::Call)
        flag = node.name.chomp(SETTER_SUFFIX)
        if node.name.ends_with?(SETTER_SUFFIX) && flag.in?(FLAG_POSITIONS.keys) && node.obj.to_s == @variable && enabled?(node.args.first?)
          flags << flag
        end
        true
      end

      def visit(node : Crystal::ASTNode)
        true
      end

      private def enabled?(value : Crystal::ASTNode?) : Bool
        !value.nil? && !(value.is_a?(Crystal::BoolLiteral) && !value.value)
      end
    end
  end
end
