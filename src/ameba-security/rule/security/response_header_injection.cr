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
  # header has low confidence. `Location` and `Access-Control-*` headers are
  # left to other rules.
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
  class ResponseHeaderInjection < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows writing request data into response headers that decide how the response is handled"
      headers %w[Content-Type Content-Disposition Refresh X-Accel-Redirect X-Sendfile Set-Cookie], as: Array(String)
      encoders [] of String, as: Array(String)
      extra_sources [] of String, as: Array(String)
    end

    HIGH_MSG   = "Request data is written into the `%s` response header; encode it or allow only known values"
    MEDIUM_MSG = "File name in `Content-Disposition` is not encoded, so a quote in it changes the header; encode the name"
    LOW_MSG    = "Request data is written into a response header; check that the client may choose this value"

    RESPONSE            = "response"
    INSTANCE_RESPONSE   = "@response"
    HEADERS             = "headers"
    HEADER_SET          = "[]="
    HEADER_ADD          = "add"
    CONTENT_TYPE_SETTER = "content_type="
    CONTENT_TYPE        = "Content-Type"
    DISPOSITION         = "content-disposition"
    LOCATION            = "location"
    CORS_PREFIX         = "access-control-"
    UNWRAPPED_METHODS   = %w[to_s not_nil!]
    BUILTIN_ENCODERS    = %w[URI.encode_path_segment URI.encode_www_form URI.encode_path HTTP::Params.encode]
    MIME_ENCODERS       = %w[MIME.from_filename MIME.from_filename? MIME.from_extension MIME.from_extension?]
    TIME_CONSTANT       = "Time"
    MAX_DEPTH           = 8

    record HeaderWrite, name : String, value : Crystal::ASTNode

    @[YAML::Field(ignore: true)]
    @encoder_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    @[YAML::Field(ignore: true)]
    @content_type_tracer : Flow::Tracer?

    protected def examine(source : Source) : Nil
      constants = Flow::ConstantTable.of(source.ast)
      Flow::Visitor.new(source.ast) do |node, frame|
        check(source, node, frame, constants) if node.is_a?(Crystal::Call)
      end
    end

    private def check(source : Source, call : Crystal::Call, frame : Flow::Frame, constants : Flow::ConstantTable) : Nil
      return unless write = header_write(call, constants)
      return if left_to_other_rules?(write.name.downcase)
      return if Flow.constant?(write.value, frame)

      origin = tracer_for(write.name).origin(write.value, frame)
      return if checked?(write.value, origin, frame)

      if origin
        report_request_data(source, write)
      elsif unencoded_file_name?(write, frame)
        report(source, write.value, MEDIUM_MSG, Confidence::Medium)
      end
    end

    private def report_request_data(source : Source, write : HeaderWrite) : Nil
      if sensitive?(write.name)
        report(source, write.value, HIGH_MSG % write.name, Confidence::High)
      else
        report(source, write.value, LOW_MSG, Confidence::Low)
      end
    end

    private def header_write(call : Crystal::Call, constants : Flow::ConstantTable) : HeaderWrite?
      case call.name
      when CONTENT_TYPE_SETTER
        return unless response_chain?(call.obj) && (value = call.args.first?)

        HeaderWrite.new(CONTENT_TYPE, value)
      when HEADER_SET, HEADER_ADD
        return unless call.args.size == 2 && headers_of_response?(call.obj)
        return unless name = header_name(call.args[0], constants)

        HeaderWrite.new(name, call.args[1])
      end
    end

    private def header_name(node : Crystal::ASTNode, constants : Flow::ConstantTable) : String?
      resolved = constants.resolve(node)
      resolved.value if resolved.is_a?(Crystal::StringLiteral)
    end

    private def headers_of_response?(node : Crystal::ASTNode?) : Bool
      node.is_a?(Crystal::Call) && node.name == HEADERS && response_chain?(node.obj)
    end

    private def response_chain?(node : Crystal::ASTNode?) : Bool
      case node
      when Crystal::Call        then node.name == RESPONSE
      when Crystal::Var         then node.name == RESPONSE
      when Crystal::InstanceVar then node.name == INSTANCE_RESPONSE
      else
        false
      end
    end

    private def left_to_other_rules?(name : String) : Bool
      name == LOCATION || name.starts_with?(CORS_PREFIX)
    end

    private def sensitive?(name : String) : Bool
      headers.any? { |header| header.compare(name, case_insensitive: true) == 0 }
    end

    private def unencoded_file_name?(write : HeaderWrite, frame : Flow::Frame) : Bool
      return false unless write.name.downcase == DISPOSITION && Flow.composed?(write.value)

      Flow.pieces(write.value).any? { |piece| !Flow.constant?(piece, frame) && !harmless?(piece, frame, 0) }
    end

    private def harmless?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH
      return true if encoder_patterns.matches?(node) || Flow::Tracer.neutral?(node) || Flow.constant?(node, frame)

      case node
      when Crystal::Var  then harmless_variable?(node, frame, depth)
      when Crystal::Call then time_based?(node) || (unwrapped?(node) && harmless?(node.obj.as(Crystal::ASTNode), frame, depth + 1))
      else
        false
      end
    end

    private def time_based?(node : Crystal::ASTNode) : Bool
      current = node
      while current.is_a?(Crystal::Call)
        current = current.obj
      end
      current.is_a?(Crystal::Path) && current.names.last == TIME_CONSTANT
    end

    private def unwrapped?(call : Crystal::Call) : Bool
      call.name.in?(UNWRAPPED_METHODS) && !call.obj.nil?
    end

    private def harmless_variable?(variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : Bool
      assignments = frame.lookup(variable.name).try(&.assignments) || Array(Flow::Assignment).new
      !assignments.empty? && assignments.all? { |assignment| harmless?(assignment.value, assignment.frame, depth + 1) }
    end

    private def checked?(value : Crystal::ASTNode, origin : Crystal::ASTNode?, frame : Flow::Frame) : Bool
      checks = Flow::ValueChecks.new(frame.root.node)
      seeds = Set(String).new
      ([value, origin].compact + Flow.pieces(value)).each { |node| seeds.concat(checks.seeds(node, frame)) }
      checks.checked?(seeds)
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
