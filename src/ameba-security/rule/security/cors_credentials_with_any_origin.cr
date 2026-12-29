require "../../support/header_writes"
require "../../support/request_data"

module Ameba::Rule::Security
  # A rule that disallows CORS responses that allow credentials for any origin.
  #
  # A page on any site can then read answers that the browser fetched with the
  # user's cookies.
  #
  # - High: the origin comes from the request without a check.
  # - Medium: the origin went through a call the rule cannot see into, or the
  #   method checks it, also with a predicate of the project
  #   (`allowed?(origin)`).
  # - Low: the literal `"*"`, which browsers reject together with credentials.
  #
  # A method or block that sets both headers is checked, on `response.headers`
  # or in a hash or named tuple literal. Headers set in a helper of another
  # file are not followed.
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
  class CorsCredentialsWithAnyOrigin < Base
    include Support::RequestData

    properties do
      since_version "0.1.0"
      description "Disallows CORS responses that allow credentials for any origin"
      min_confidence :high, as: Confidence
      extra_sources [] of String, as: Array(String)
    end

    MSG          = "Any origin is allowed with credentials; answer only origins from an allow-list"
    MSG_INDIRECT = "An origin that may come from the request is allowed with credentials; answer only origins from an allow-list"
    MSG_WILDCARD = "Wildcard origin with credentials is rejected by browsers; name the allowed origin"

    ORIGIN_HEADER      = "access-control-allow-origin"
    CREDENTIALS_HEADER = "access-control-allow-credentials"
    CREDENTIALS_ON     = "true"
    WILDCARD           = "*"
    TO_S               = "to_s"
    PREDICATE_SUFFIX   = '?'

    record HeaderSet, node : Crystal::ASTNode, name : String, value : Crystal::ASTNode

    @[YAML::Field(ignore: true)]
    private getter tracer : Flow::Tracer { Flow::Tracer.new(request_sources) }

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
        report(source, header.node, MSG_WILDCARD, Confidence::Low)
      elsif reach = tracer.reach(value, frame)
        report_reach(source, header, reach, value, frame, scope)
      end
    end

    private def report_reach(source : Source, header : HeaderSet, reach : Flow::Tracer::Reach, value : Crystal::ASTNode, frame : Flow::Frame, scope : Crystal::ASTNode) : Nil
      level = reach.direct ? Confidence::High : Confidence::Medium
      level = level.lower || Confidence::Low if checked?(value, frame, scope, header.node) || allow_listed?(value, frame, scope, header.node)
      report(source, header.node, reach.direct ? MSG : MSG_INDIRECT, level)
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
      return Array(HeaderSet).new if call.name == Support::HeaderWrites::MERGE_METHOD

      Support::HeaderWrites.of(call, frame).compact_map do |write|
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

    # `allowed?(origin) ? origin : ""` and `return unless origin_allowed?(origin)`:
    # a predicate of the project decides which origins are answered.
    private def allow_listed?(value : Crystal::ASTNode, frame : Flow::Frame, scope : Crystal::ASTNode, write : Crystal::ASTNode) : Bool
      checks = Flow::ValueChecks.new(scope)
      forms = branches(value).flat_map { |branch| checks.seeds(branch, frame).to_a }.to_set
      return true if Flow::NodeFinder.found_in?(value) { |node| predicate_on?(node, forms) }

      Flow::NodeFinder.found_in?(scope) { |node| predicate_on?(node, forms) && written_before?(node, write.location) }
    end

    private def branches(node : Crystal::ASTNode) : Array(Crystal::ASTNode)
      node.is_a?(Crystal::If) ? branches(node.then) + branches(node.else) : [node]
    end

    private def predicate_on?(node : Crystal::ASTNode, forms : Set(String)) : Bool
      node.is_a?(Crystal::Call) && node.name.ends_with?(PREDICATE_SUFFIX) && node.args.any? { |argument| forms.includes?(argument.to_s) }
    end

    private def written_before?(node : Crystal::ASTNode, limit : Crystal::Location?) : Bool
      location = node.location
      return true unless limit && location

      Flow.position(location) < Flow.position(limit)
    end
  end
end
