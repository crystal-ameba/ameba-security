require "../../support/header_writes"
require "../../support/request_data"

module Ameba::Rule::Security
  # A rule that disallows writing request data into response headers that decide how the response is handled.
  #
  # The standard library rejects line breaks in header values but keeps quotes
  # and semicolons, so a client can change the parameters of
  # `Content-Disposition` or the type of the content.
  #
  # - High: request data in a header from `Headers` other than
  #   `Content-Disposition`.
  # - Medium: request data in `Content-Disposition`, or a file name in it that
  #   is not encoded.
  # - Low: request data in any other header.
  #
  # A value that went through a call the rule cannot see into, or that the
  # method checks before the write, is reported one level lower. A cookie
  # written with `HTTP::Cookie#to_set_cookie_header` is not reported.
  # `Location` and `Access-Control-*` headers and `response.cookies` are left
  # to other rules.
  #
  # For example, this is considered invalid:
  #
  # ```
  # response.headers["Content-Disposition"] = "attachment; filename=\"#{params["name"]}\""
  # response.content_type = params["type"]
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # name = URI.encode_path_segment(params["name"])
  # response.headers["Content-Disposition"] = "attachment; filename*=UTF-8''#{name}"
  # response.content_type = MIME.from_filename(path)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/ResponseHeaderInjection:
  #   Enabled: true
  #   MinConfidence: High
  #   Headers: [Content-Type, Content-Disposition, Refresh, X-Accel-Redirect, X-Sendfile, Set-Cookie]
  #   ExtraSanitizers: []
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-116](https://cwe.mitre.org/data/definitions/116.html)
  class ResponseHeaderInjection < Base
    include Support::RequestData

    properties do
      since_version "0.1.0"
      description "Disallows writing request data into response headers that decide how the response is handled"
      min_confidence :high, as: Confidence
      enabled false
      headers %w[Content-Type Content-Disposition Refresh X-Accel-Redirect X-Sendfile Set-Cookie], as: Array(String)
      extra_sanitizers [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    MSG_HIGH     = "Request data is written into the `%s` response header; encode it or allow only known values"
    MSG_INDIRECT = "Request data that the rule cannot follow to its origin may be written into the `%s` response header; encode it or allow only known values"
    MSG_CHECKED  = "Request data may be written into the `%s` response header; make sure the check before it covers every value"
    MSG_MEDIUM   = "File name in `Content-Disposition` is not encoded, so a quote in it changes the header; encode the name"
    MSG_LOW      = "Request data is written into a response header; check that the client may choose this value"

    CONTENT_TYPE_SETTER = "content_type="
    CONTENT_TYPE        = "Content-Type"
    DISPOSITION         = "content-disposition"
    LOCATION            = "location"
    CORS_PREFIX         = "access-control-"
    UNWRAPPED_METHODS   = %w[to_s not_nil!]
    SANITIZERS          = %w[URI.encode_path_segment URI.encode_www_form URI.encode_path HTTP::Params.encode to_set_cookie_header]
    MIME_ENCODERS       = %w[MIME.from_filename MIME.from_filename? MIME.from_extension MIME.from_extension?]
    TIME_TYPE           = "Time"
    TIME_CONSTRUCTORS   = %w[utc local unix unix_ms]
    TIME_FORMATTERS     = %w[to_rfc3339 to_rfc2822 to_unix to_unix_ms to_unix_f]
    TIME_FORMAT_METHOD  = "to_s"
    HTTP_TIME_FORMATTER = Flow::CallPattern.parse("HTTP.format_time")
    MAX_DEPTH           = 8

    @[YAML::Field(ignore: true)]
    private getter sanitizer_patterns : Flow::CallPatternSet { Flow::CallPatternSet.from_config(SANITIZERS + extra_sanitizers) }

    @[YAML::Field(ignore: true)]
    private getter tracer : Flow::Tracer { Flow::Tracer.new(request_sources, sanitizer_patterns) }

    @[YAML::Field(ignore: true)]
    private getter content_type_tracer : Flow::Tracer do
      Flow::Tracer.new(
        request_sources,
        Flow::CallPatternSet.from_config(SANITIZERS + extra_sanitizers, MIME_ENCODERS)
      )
    end

    def test(source, node : Crystal::Call, scope : AST::Scope)
      writes(node, scope).each { |write| check(source, node, write, scope) }
    end

    private def writes(call : Crystal::Call, scope : AST::Scope) : Array(Support::HeaderWrites::Write)
      return Support::HeaderWrites.of(call, scope) unless call.name == CONTENT_TYPE_SETTER

      receiver = call.obj
      value = call.args.first?
      return Array(Support::HeaderWrites::Write).new unless receiver && value && Flow::Roots.response?(receiver, scope)

      [Support::HeaderWrites::Write.new(Crystal::StringLiteral.new(CONTENT_TYPE), value)]
    end

    private def check(source : Source, call : Crystal::Call, write : Support::HeaderWrites::Write, scope : AST::Scope) : Nil
      return unless name = write.text(scope)
      return if left_to_other_rules?(name.downcase)

      value = write.value
      return if Flow.constant?(value, scope)

      reach = tracer_for(name).reach(value, scope)
      if reach
        report_request_data(source, write, name, reach, checked?(value, reach.origin, call, scope))
      elsif unencoded_file_name?(name, value, scope)
        level = checked?(value, nil, call, scope) ? Confidence::Low : Confidence::Medium
        report(source, value, MSG_MEDIUM, level)
      end
    end

    private def report_request_data(source : Source, write : Support::HeaderWrites::Write, name : String, reach : Flow::Tracer::Reach, checked : Bool) : Nil
      level = sensitive?(name) ? Confidence::High : Confidence::Low
      level = level.lower || level if name.downcase == DISPOSITION
      level = level.lower unless reach.direct
      level = (level.try(&.lower) || Confidence::Low) if checked && level
      return unless level

      report(source, write.value, message_for(name, level, reach, checked), level)
    end

    private def message_for(name : String, level : Confidence, reach : Flow::Tracer::Reach, checked : Bool) : String
      return MSG_LOW if level.low? && !sensitive?(name)
      return MSG_CHECKED % name if checked
      return MSG_INDIRECT % name unless reach.direct

      MSG_HIGH % name
    end

    private def left_to_other_rules?(name : String) : Bool
      name == LOCATION || name.starts_with?(CORS_PREFIX)
    end

    private def sensitive?(name : String) : Bool
      headers.any? { |header| header.compare(name, case_insensitive: true) == 0 }
    end

    private def unencoded_file_name?(name : String, value : Crystal::ASTNode, scope : AST::Scope) : Bool
      return false unless name.downcase == DISPOSITION && Flow.composed?(value)

      Flow.pieces(value).any? { |piece| !Flow.constant?(piece, scope) && !harmless?(piece, scope, 0) }
    end

    private def harmless?(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32) : Bool
      return false if depth > MAX_DEPTH
      return true if sanitizer_patterns.matches?(node, scope) || Flow::Tracer.neutral?(node) || Flow.constant?(node, scope)

      case node
      when Crystal::Var  then harmless_variable?(node, scope, depth)
      when Crystal::Call then time_value?(node, scope) || (unwrapped?(node) && harmless?(node.obj.as(Crystal::ASTNode), scope, depth + 1))
      else
        false
      end
    end

    private def time_value?(call : Crystal::Call, scope : AST::Scope) : Bool
      return true if HTTP_TIME_FORMATTER.matches?(call, scope)
      return true if call.name.in?(TIME_FORMATTERS) && !call.obj.nil?
      return true if call.name == TIME_FORMAT_METHOD && call.args.first?.is_a?(Crystal::StringLiteral)

      time_constructor_chain?(call, scope)
    end

    private def time_constructor_chain?(call : Crystal::Call, scope : AST::Scope) : Bool
      current = call
      while (receiver = current.obj).is_a?(Crystal::Call)
        current = receiver
      end
      current.name.in?(TIME_CONSTRUCTORS) && Flow.constant_named?(current.obj, TIME_TYPE, scope)
    end

    private def unwrapped?(call : Crystal::Call) : Bool
      call.name.in?(UNWRAPPED_METHODS) && !call.obj.nil?
    end

    private def harmless_variable?(variable : Crystal::Var, scope : AST::Scope, depth : Int32) : Bool
      assignments = scope.assignments(variable.name)
      !assignments.empty? && assignments.all? { |assignment| harmless?(assignment.value, assignment.scope, depth + 1) }
    end

    private def checked?(value : Crystal::ASTNode, origin : Crystal::ASTNode?, call : Crystal::Call, scope : AST::Scope) : Bool
      checks = Flow::ValueChecks.new(scope.unit.node)
      seeds = Set(String).new
      ([value, origin].compact + Flow.pieces(value)).each { |node| seeds.concat(checks.seeds(node, scope)) }
      checks.checked?(seeds, call)
    end

    private def tracer_for(name : String) : Flow::Tracer
      name.compare(CONTENT_TYPE, case_insensitive: true) == 0 ? content_type_tracer : tracer
    end
  end
end
