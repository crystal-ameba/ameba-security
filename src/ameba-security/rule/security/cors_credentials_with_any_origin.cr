require "./request_data"

module Ameba::Rule::Security
  # A rule that disallows CORS responses that allow credentials for any origin.
  #
  # A page on any site can then read answers that the browser fetched with
  # the user's cookies. A method or block that sets `Access-Control-Allow-Credentials`
  # to `"true"` and also sets `Access-Control-Allow-Origin` is checked. An origin
  # value that comes from the request without a check has high confidence. The
  # literal `"*"` has low confidence, because browsers reject it together
  # with credentials, so it is a settings smell and not shown by default.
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
    include RequestData

    properties do
      since_version "0.1.0"
      description "Disallows CORS responses that allow credentials for any origin"
      extra_sources [] of String, as: Array(String)
    end

    MSG          = "Any origin is allowed with credentials; answer only origins from an allow-list"
    WILDCARD_MSG = "Wildcard origin with credentials is rejected by browsers; name the allowed origin"

    ORIGIN_HEADER      = "access-control-allow-origin"
    CREDENTIALS_HEADER = "access-control-allow-credentials"
    CREDENTIALS_ON     = "true"
    WILDCARD           = "*"

    SETTER_METHODS = %w[[]= add set]

    record HeaderSet, node : Crystal::ASTNode, name : String, value : Crystal::ASTNode

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      header_sets(node).each { |header| check_origin(source, header, frame) }
    end

    def test(source, node : Crystal::Assign, frame : Flow::Frame)
      header_sets(node.value).each { |header| check_origin(source, header, frame) }
    end

    private def check_origin(source : Source, header : HeaderSet, frame : Flow::Frame) : Nil
      return unless header.name == ORIGIN_HEADER
      return unless scope = credentials_scope(frame)

      value = header.value
      if value.is_a?(Crystal::StringLiteral)
        report(source, header.node, WILDCARD_MSG, Confidence::Low) if value.value == WILDCARD
      elsif tracer.origin(value, frame) && !checked?(value, frame, scope)
        report(source, header.node, MSG, Confidence::High)
      end
    end

    private def header_sets(node : Crystal::ASTNode) : Array(HeaderSet)
      sets = Array(HeaderSet).new
      case node
      when Crystal::Call
        sets << HeaderSet.new(node, header_name(node.args[0]?), node.args[1]) if setter?(node)
        node.args.each { |arg| sets.concat(hash_sets(arg)) }
        node.named_args.try(&.each { |arg| sets.concat(hash_sets(arg.value)) })
      when Crystal::HashLiteral
        sets.concat(hash_sets(node))
      end
      sets
    end

    private def setter?(call : Crystal::Call) : Bool
      call.name.in?(SETTER_METHODS) && !call.obj.nil? && call.args.size == 2
    end

    private def hash_sets(node : Crystal::ASTNode) : Array(HeaderSet)
      return Array(HeaderSet).new unless node.is_a?(Crystal::HashLiteral)

      node.entries.map { |entry| HeaderSet.new(entry.value, header_name(entry.key), entry.value) }
    end

    private def header_name(node : Crystal::ASTNode?) : String
      node.is_a?(Crystal::StringLiteral) ? node.value.downcase : ""
    end

    private def credentials_scope(frame : Flow::Frame) : Crystal::ASTNode?
      current = frame
      loop do
        return if current.root? && !current.node.is_a?(Crystal::Def)
        return current.node if credentials?(current.node)
        return unless parent = current.parent

        current = parent
      end
    end

    private def credentials?(scope : Crystal::ASTNode) : Bool
      finder = CredentialsFinder.new
      scope.accept(finder)
      finder.found?
    end

    private def checked?(value : Crystal::ASTNode, frame : Flow::Frame, scope : Crystal::ASTNode) : Bool
      checks = Flow::ValueChecks.new(scope)
      checks.checked?(checks.seeds(value, frame))
    end

    private def tracer : Flow::Tracer
      @tracer ||= Flow::Tracer.new([request_source] of Flow::TaintSource)
    end

    private class CredentialsFinder < Crystal::Visitor
      getter? found = false

      def visit(node : Crystal::Call)
        @found = true if credentials_call?(node)
        true
      end

      def visit(node : Crystal::HashLiteral)
        @found = true if node.entries.any? { |entry| credentials_pair?(entry.key, entry.value) }
        true
      end

      def visit(node : Crystal::ASTNode)
        true
      end

      private def credentials_call?(call : Crystal::Call) : Bool
        call.name.in?(SETTER_METHODS) && call.args.size == 2 && credentials_pair?(call.args[0], call.args[1])
      end

      private def credentials_pair?(key : Crystal::ASTNode, value : Crystal::ASTNode) : Bool
        key.is_a?(Crystal::StringLiteral) && key.value.downcase == CREDENTIALS_HEADER &&
          value.is_a?(Crystal::StringLiteral) && value.value == CREDENTIALS_ON
      end
    end
  end
end
