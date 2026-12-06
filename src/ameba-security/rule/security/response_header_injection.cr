require "./header_writes"
require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows writing request data into response headers that decide how the response is handled.
  #
  # The standard library rejects line breaks in header values, so such a value
  # makes the response fail, but it keeps quotes and semicolons. A client can
  # then change the parameters of `Content-Disposition` or the type of the
  # content. Only request data in a sensitive header (`Content-Type`,
  # `Content-Disposition`, `Refresh`, `X-Accel-Redirect`, `X-Sendfile`,
  # `Set-Cookie`) is reported by default. A file name in `Content-Disposition`
  # that is not encoded has medium confidence, and request data in any other
  # header has low confidence. A value that went through a call the rule cannot
  # see into has one level less, and so has a value that the method checks
  # before the write. `Location` and `Access-Control-*` headers are left to
  # other rules, and so are cookies set through `response.cookies`. With
  # default settings only request data in a sensitive header is reported.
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
  #   Encoders: []
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-116](https://cwe.mitre.org/data/definitions/116.html)
  #
  # Docs: [HTTP::Headers](https://crystal-lang.org/api/latest/HTTP/Headers.html), [HTTP::Server::Response](https://crystal-lang.org/api/latest/HTTP/Server/Response.html), [Time](https://crystal-lang.org/api/latest/Time.html)
  class ResponseHeaderInjection < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows writing request data into response headers that decide how the response is handled"
      headers %w[Content-Type Content-Disposition Refresh X-Accel-Redirect X-Sendfile Set-Cookie], as: Array(String)
      encoders [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    HIGH_MSG     = "Request data is written into the `%s` response header; encode it or allow only known values"
    INDIRECT_MSG = "Request data may be written into the `%s` response header through a call the rule cannot see into; encode it or allow only known values"
    CHECKED_MSG  = "Request data may be written into the `%s` response header; make sure the check before it covers every value"
    MEDIUM_MSG   = "File name in `Content-Disposition` is not encoded, so a quote in it changes the header; encode the name"
    LOW_MSG      = "Request data is written into a response header; check that the client may choose this value"

    CONTENT_TYPE_SETTER = "content_type="
    CONTENT_TYPE        = "Content-Type"
    DISPOSITION         = "content-disposition"
    LOCATION            = "location"
    CORS_PREFIX         = "access-control-"
    UNWRAPPED_METHODS   = %w[to_s not_nil!]
    BUILTIN_ENCODERS    = %w[URI.encode_path_segment URI.encode_www_form URI.encode_path HTTP::Params.encode]
    MIME_ENCODERS       = %w[MIME.from_filename MIME.from_filename? MIME.from_extension MIME.from_extension?]
    TIME_TYPE           = "Time"
    TIME_CONSTRUCTORS   = %w[utc local unix unix_ms]
    TIME_FORMATTERS     = %w[to_rfc3339 to_rfc2822 to_unix to_unix_ms to_unix_f]
    TIME_FORMAT_METHOD  = "to_s"
    HTTP_TIME_FORMATTER = Flow::CallPattern.parse("HTTP.format_time")
    MAX_DEPTH           = 8

    @[YAML::Field(ignore: true)]
    @encoder_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    @[YAML::Field(ignore: true)]
    @content_type_tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      writes(node, frame).each { |write| check(source, node, write, frame) }
    end

    private def writes(call : Crystal::Call, frame : Flow::Frame) : Array(HeaderWrites::Write)
      return HeaderWrites.of(call, frame) unless call.name == CONTENT_TYPE_SETTER

      receiver = call.obj
      value = call.args.first?
      return Array(HeaderWrites::Write).new unless receiver && value && Flow::Roots.response?(receiver, frame)

      [HeaderWrites::Write.new(Crystal::StringLiteral.new(CONTENT_TYPE), value)]
    end

    private def check(source : Source, call : Crystal::Call, write : HeaderWrites::Write, frame : Flow::Frame) : Nil
      return unless name = write.text(frame)
      return if left_to_other_rules?(name.downcase)

      value = write.value
      return if Flow.constant?(value, frame)

      reach = tracer_for(name).reach(value, frame)
      if reach
        report_request_data(source, write, name, reach, checked?(value, reach.origin, call, frame))
      elsif unencoded_file_name?(name, value, frame)
        level = checked?(value, nil, call, frame) ? Confidence::Low : Confidence::Medium
        report(source, value, MEDIUM_MSG, level)
      end
    end

    private def report_request_data(source : Source, write : HeaderWrites::Write, name : String, reach : Flow::Tracer::Reach, checked : Bool) : Nil
      level = sensitive?(name) ? Confidence::High : Confidence::Low
      level = level.lower unless reach.direct
      level = (level.try(&.lower) || Confidence::Low) if checked && level
      return unless level

      report(source, write.value, message_for(name, level, reach, checked), level)
    end

    private def message_for(name : String, level : Confidence, reach : Flow::Tracer::Reach, checked : Bool) : String
      return LOW_MSG if level.low? && !sensitive?(name)
      return CHECKED_MSG % name if checked
      return INDIRECT_MSG % name unless reach.direct

      HIGH_MSG % name
    end

    private def left_to_other_rules?(name : String) : Bool
      name == LOCATION || name.starts_with?(CORS_PREFIX)
    end

    private def sensitive?(name : String) : Bool
      headers.any? { |header| header.compare(name, case_insensitive: true) == 0 }
    end

    private def unencoded_file_name?(name : String, value : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless name.downcase == DISPOSITION && Flow.composed?(value)

      Flow.pieces(value).any? { |piece| !Flow.constant?(piece, frame) && !harmless?(piece, frame, 0) }
    end

    private def harmless?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH
      return true if encoder_patterns.matches?(node, frame) || Flow::Tracer.neutral?(node) || Flow.constant?(node, frame)

      case node
      when Crystal::Var  then harmless_variable?(node, frame, depth)
      when Crystal::Call then time_value?(node, frame) || (unwrapped?(node) && harmless?(node.obj.as(Crystal::ASTNode), frame, depth + 1))
      else
        false
      end
    end

    private def time_value?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return true if HTTP_TIME_FORMATTER.matches?(call, frame)
      return true if call.name.in?(TIME_FORMATTERS) && !call.obj.nil?
      return true if call.name == TIME_FORMAT_METHOD && call.args.first?.is_a?(Crystal::StringLiteral)

      time_constructor_chain?(call, frame)
    end

    private def time_constructor_chain?(call : Crystal::Call, frame : Flow::Frame) : Bool
      current = call
      while (receiver = current.obj).is_a?(Crystal::Call)
        current = receiver
      end
      current.name.in?(TIME_CONSTRUCTORS) && Flow.constant_named?(current.obj, TIME_TYPE, frame)
    end

    private def unwrapped?(call : Crystal::Call) : Bool
      call.name.in?(UNWRAPPED_METHODS) && !call.obj.nil?
    end

    private def harmless_variable?(variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : Bool
      assignments = frame.lookup(variable.name).try(&.assignments) || Array(Flow::Assignment).new
      !assignments.empty? && assignments.all? { |assignment| harmless?(assignment.value, assignment.frame, depth + 1) }
    end

    private def checked?(value : Crystal::ASTNode, origin : Crystal::ASTNode?, call : Crystal::Call, frame : Flow::Frame) : Bool
      checks = Flow::ValueChecks.new(frame.unit.node)
      seeds = Set(String).new
      ([value, origin].compact + Flow.pieces(value)).each { |node| seeds.concat(checks.seeds(node, frame)) }
      checks.checked?(seeds, call)
    end

    private def tracer_for(name : String) : Flow::Tracer
      name.compare(CONTENT_TYPE, case_insensitive: true) == 0 ? content_type_tracer : tracer
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource, encoder_patterns)
    end

    private def content_type_tracer : Flow::Tracer
      @content_type_tracer ||= Flow::Tracer.new(
        [request_source] of Flow::TaintSource,
        Flow::CallPatternSet.from_config(encoders, BUILTIN_ENCODERS + MIME_ENCODERS)
      )
    end

    private def encoder_patterns : Flow::CallPatternSet
      @encoder_patterns ||= Flow::CallPatternSet.from_config(encoders, BUILTIN_ENCODERS)
    end
  end
end
