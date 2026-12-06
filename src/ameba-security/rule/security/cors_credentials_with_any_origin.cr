require "./header_writes"
require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows CORS responses that allow credentials for any origin.
  #
  # A page on any site can then read answers that the browser fetched with
  # the user's cookies. A method or block that sets `Access-Control-Allow-Credentials`
  # to `"true"` and also sets `Access-Control-Allow-Origin` is checked. An origin
  # value that comes from the request without a check has high confidence. The
  # literal `"*"` has low confidence, because browsers reject it together
  # with credentials, so it is a settings smell and not shown by default. An
  # origin that went through a call the rule cannot see into, or that the
  # method checks, has one level less. With default settings only an origin
  # from the request is reported. Headers are found on `response.headers` (also
  # through a local) and in a hash or named tuple literal that holds both
  # header names, which is reported wherever it is written. Headers set in a
  # helper method of another file are not followed.
  #
  # For example, this is considered invalid:
  #
  # ```
  # response.headers["Access-Control-Allow-Credentials"] = "true"
  # response.headers["Access-Control-Allow-Origin"] = request.headers["Origin"]
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # origin = request.headers["Origin"]?
  # if origin && ALLOWED_ORIGINS.includes?(origin)
  #   response.headers["Access-Control-Allow-Credentials"] = "true"
  #   response.headers["Access-Control-Allow-Origin"] = origin
  # end
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/CorsCredentialsWithAnyOrigin:
  #   Enabled: true
  #   MinConfidence: High
  #   ExtraSources: []
  # ```
  #
  # Reference: [CWE-942](https://cwe.mitre.org/data/definitions/942.html)
  #
  # Docs: [HTTP::Headers](https://crystal-lang.org/api/latest/HTTP/Headers.html), [HTTP::Server::Response](https://crystal-lang.org/api/latest/HTTP/Server/Response.html)
  class CorsCredentialsWithAnyOrigin < Base
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows CORS responses that allow credentials for any origin"
      extra_sources [] of String, as: Array(String)
    end

    MSG          = "Any origin is allowed with credentials; answer only origins from an allow-list"
    INDIRECT_MSG = "An origin that may come from the request is allowed with credentials; answer only origins from an allow-list"
    WILDCARD_MSG = "Wildcard origin with credentials is rejected by browsers; name the allowed origin"

    ORIGIN_HEADER      = "access-control-allow-origin"
    CREDENTIALS_HEADER = "access-control-allow-credentials"
    CREDENTIALS_ON     = "true"
    WILDCARD           = "*"
    TO_S               = "to_s"

    record HeaderSet, node : Crystal::ASTNode, name : String, value : Crystal::ASTNode

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    protected def examine(source : Source) : Nil
      scopes = credential_scopes(source.ast)
      Flow::Visitor.new(source.ast) do |node, frame|
        header_sets_of(node, frame).each { |header| check_origin(source, header, frame, scopes) }
      end
    end

    private def credential_scopes(ast : Crystal::ASTNode) : Set(UInt64)
      scopes = Set(UInt64).new
      Flow::Visitor.new(ast) do |node, frame|
        next unless header_sets_of(node, frame).any? { |header| credentials?(header, frame) }

        current = frame
        loop do
          scopes << current.node.object_id
          break unless parent = current.parent

          current = parent
        end
      end
      scopes
    end

    private def header_sets_of(node : Crystal::ASTNode, frame : Flow::Frame) : Array(HeaderSet)
      case node
      when Crystal::Call   then header_sets(node, frame)
      when Crystal::Assign then literal_sets(node.value)
      else
        Array(HeaderSet).new
      end
    end

    private def check_origin(source : Source, header : HeaderSet, frame : Flow::Frame, scopes : Set(UInt64)) : Nil
      return unless header.name == ORIGIN_HEADER
      return unless scope = credentials_scope(frame, scopes)

      value = header.value
      if wildcard?(value, frame)
        report(source, header.node, WILDCARD_MSG, Confidence::Low)
      elsif reach = tracer.reach(value, frame)
        report_reach(source, header, reach, value, frame, scope)
      end
    end

    private def report_reach(source : Source, header : HeaderSet, reach : Flow::Tracer::Reach, value : Crystal::ASTNode, frame : Flow::Frame, scope : Crystal::ASTNode) : Nil
      level = reach.direct ? Confidence::High : Confidence::Medium
      level = level.lower || Confidence::Low if checked?(value, frame, scope, header.node)
      report(source, header.node, reach.direct ? MSG : INDIRECT_MSG, level)
    end

    private def wildcard?(value : Crystal::ASTNode, frame : Flow::Frame) : Bool
      resolved = frame.constants.resolve(value)
      resolved.is_a?(Crystal::StringLiteral) && resolved.value == WILDCARD
    end

    private def header_sets(call : Crystal::Call, frame : Flow::Frame) : Array(HeaderSet)
      sets = single_sets(call, frame)
      call.args.each { |arg| sets.concat(literal_sets(arg)) }
      call.named_args.try(&.each { |arg| sets.concat(literal_sets(arg.value)) })
      sets
    end

    private def single_sets(call : Crystal::Call, frame : Flow::Frame) : Array(HeaderSet)
      return Array(HeaderSet).new if call.name == HeaderWrites::MERGE_METHOD

      HeaderWrites.of(call, frame).compact_map do |write|
        name = write.text(frame)
        HeaderSet.new(call, name.downcase, write.value) if name
      end
    end

    private def literal_sets(node : Crystal::ASTNode) : Array(HeaderSet)
      case node
      when Crystal::HashLiteral
        node.entries.map { |entry| HeaderSet.new(entry.value, header_name(entry.key), entry.value) }
      when Crystal::NamedTupleLiteral
        node.entries.map { |entry| HeaderSet.new(entry.value, entry.key.downcase, entry.value) }
      else
        Array(HeaderSet).new
      end
    end

    private def header_name(node : Crystal::ASTNode) : String
      node.is_a?(Crystal::StringLiteral) ? node.value.downcase : ""
    end

    private def credentials?(header : HeaderSet, frame : Flow::Frame) : Bool
      header.name == CREDENTIALS_HEADER && enabled?(header.value, frame)
    end

    private def enabled?(value : Crystal::ASTNode, frame : Flow::Frame) : Bool
      resolved = frame.constants.resolve(value)
      return resolved.value == CREDENTIALS_ON if resolved.is_a?(Crystal::StringLiteral)

      resolved.is_a?(Crystal::Call) && resolved.name == TO_S && resolved.obj.try { |obj| obj.is_a?(Crystal::BoolLiteral) && obj.value } == true
    end

    private def credentials_scope(frame : Flow::Frame, scopes : Set(UInt64)) : Crystal::ASTNode?
      current = frame
      loop do
        return if current.root? && !current.node.is_a?(Crystal::Def)
        return current.node if scopes.includes?(current.node.object_id)
        return unless parent = current.parent

        current = parent
      end
    end

    private def checked?(value : Crystal::ASTNode, frame : Flow::Frame, scope : Crystal::ASTNode, before : Crystal::ASTNode) : Bool
      checks = Flow::ValueChecks.new(scope)
      checks.checked?(checks.seeds(value, frame), before)
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource)
    end
  end
end
