module Ameba::Security::Flow
  abstract class TaintSource
    abstract def matches?(node : Crystal::ASTNode, scope : AST::Scope) : Bool

    def handed_in?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      false
    end

    def follows_overwrite?(node : Crystal::ASTNode, variable : AST::Variable) : Bool
      false
    end

    # A parameter that is a source until it gets a new value.
    def parameter?(variable : AST::Variable, scope : AST::Scope) : Bool
      false
    end
  end

  class RequestSource < TaintSource
    STDLIB_REQUEST_MEMBERS = %w[
      headers cookies body path query query_params form_params form_params? resource
      hostname host_with_port uri method if_match if_none_match
    ]
    FRAMEWORK_REQUEST_MEMBERS = %w[params full_path host data attributes files request request_data]
    REQUEST_MEMBERS           = STDLIB_REQUEST_MEMBERS + FRAMEWORK_REQUEST_MEMBERS

    CONTEXT_METHODS = %w[
      fetch_query_params fetch_path_params fetch_json_params
      fetch_body_params fetch_file_params get_req_header get_req_header? get_req_cookie
    ]

    FORM_PART_MEMBERS = %w[filename name headers body]
    FORM_PARSE        = CallPattern.parse("HTTP::FormData.parse")

    ATHENA_ROUTE_PREFIXES            = %w[Athena::Routing::Annotations ARTA]
    ATHENA_ROUTE_NAMES               = %w[Get Post Put Patch Delete Head Link Unlink Route]
    ACTION_CONTROLLER_ROUTE_PREFIXES = %w[ActionController::Route AC::Route]
    ACTION_CONTROLLER_ROUTE_NAMES    = %w[GET POST PUT PATCH DELETE OPTIONS WebSocket Filter]
    ROUTE_ANNOTATIONS                = {
      ATHENA_ROUTE_PREFIXES            => ATHENA_ROUTE_NAMES,
      ACTION_CONTROLLER_ROUTE_PREFIXES => ACTION_CONTROLLER_ROUTE_NAMES,
    }

    MAPPING_PREFIXES = %w[Athena::Framework::Annotations ATH::Annotations ATHA]
    MAPPING_NAMES    = %w[MapRequestBody MapQueryString]

    BODY_ARGUMENT = "body"
    PARAMS_MEMBER = "params"

    def self.route_name(candidate : Crystal::Annotation, scope : AST::Scope) : String?
      ROUTE_ANNOTATIONS.each do |prefixes, names|
        found = annotation_name(candidate, prefixes, names, scope)
        return found if found
      end
    end

    def self.annotation_name(candidate : Crystal::Annotation, prefixes : Array(String), names : Array(String), scope : AST::Scope) : String?
      names.find { |name| prefixes.any? { |prefix| scope.constants.named?(candidate.path, "#{prefix}::#{name}") } }
    end

    def initialize(@extra : CallPatternSet = CallPatternSet.new)
    end

    def matches?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      return true if documented?(node, scope)

      chain = chain(node)
      !chain.nil? && carrying?(Roots.kind(chain[0], scope), chain[1]) && !Roots.handed_in?(chain[0], scope)
    end

    def handed_in?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      return false if documented?(node, scope)

      chain = chain(node)
      !chain.nil? && Roots.handed_in?(chain[0], scope)
    end

    def follows_overwrite?(node : Crystal::ASTNode, variable : AST::Variable) : Bool
      variable.overwritten_before?(node)
    end

    def parameter?(variable : AST::Variable, scope : AST::Scope) : Bool
      owner = variable.scope
      routes = owner.annotations.select { |candidate| route?(candidate, scope) }
      return false if routes.empty?

      definition = owner.node
      return false unless definition.is_a?(Crystal::Def)

      arg = definition.args.find { |candidate| candidate.name == variable.name }
      !arg.nil? && request_parameter?(arg, routes, scope)
    end

    private def documented?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      @extra.matches?(node, scope) || routed_parameter?(node, scope) || declared_name?(node, scope) || form_part_member?(node, scope)
    end

    private def carrying?(kind : Roots::Kind?, members : Array(String)) : Bool
      return false unless kind
      return true if kind.parameters?

      members.each do |member|
        next if member == Roots::NOT_NIL

        case kind
        in .request?    then return member.in?(REQUEST_MEMBERS)
        in .response?   then return false
        in .parameters? then return true
        in .context?
          return true if member == PARAMS_MEMBER || member.in?(CONTEXT_METHODS)

          kind = contextual_kind(member) || return false
        end
      end
      false
    end

    private def contextual_kind(member : String) : Roots::Kind?
      case member
      when Roots::REQUEST_MEMBER  then Roots::Kind::Request
      when Roots::RESPONSE_MEMBER then Roots::Kind::Response
      end
    end

    private def form_part_member?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      return false unless node.is_a?(Crystal::Call) && node.name.in?(FORM_PART_MEMBERS)

      obj = node.obj
      return false unless obj.is_a?(Crystal::Var)

      variable = scope.find_variable(obj.name)
      return false unless variable && variable.kind.block_parameter?

      owner = variable.owner
      !owner.nil? && FORM_PARSE.matches?(owner, scope)
    end

    private def routed_parameter?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      return false unless node.is_a?(Crystal::Var)

      variable = scope.find_variable(node.name)
      return false unless variable && variable.kind.parameter?

      !variable.overwritten_before?(node) && parameter?(variable, scope)
    end

    private def route?(candidate : Crystal::Annotation, scope : AST::Scope) : Bool
      !RequestSource.route_name(candidate, scope).nil?
    end

    private def annotation?(candidate : Crystal::Annotation, prefixes : Array(String), names : Array(String), scope : AST::Scope) : Bool
      !RequestSource.annotation_name(candidate, prefixes, names, scope).nil?
    end

    private def request_parameter?(arg : Crystal::Arg, routes : Array(Crystal::Annotation), scope : AST::Scope) : Bool
      return true if RequestTypes.text?(arg.restriction)

      (mapped?(arg, scope) || named_as_body?(arg, routes, scope)) && !RequestTypes.scalar?(arg.restriction)
    end

    private def named_as_body?(arg : Crystal::Arg, routes : Array(Crystal::Annotation), scope : AST::Scope) : Bool
      routes.any? { |route| body_name(route, scope) == arg.name }
    end

    private def body_name(route : Crystal::Annotation, scope : AST::Scope) : String?
      return unless annotation?(route, ACTION_CONTROLLER_ROUTE_PREFIXES, ACTION_CONTROLLER_ROUTE_NAMES, scope)

      value = route.named_args.try(&.find { |named| named.name == BODY_ARGUMENT }).try(&.value)
      case value
      when Crystal::SymbolLiteral, Crystal::StringLiteral then value.value
      when Crystal::Call                                  then value.name if value.obj.nil? && value.args.empty?
      end
    end

    private def mapped?(arg : Crystal::Arg, scope : AST::Scope) : Bool
      arg.parsed_annotations.try(&.any? { |candidate| mapping?(candidate, scope) }) || false
    end

    private def mapping?(candidate : Crystal::Annotation, scope : AST::Scope) : Bool
      annotation?(candidate, MAPPING_PREFIXES, MAPPING_NAMES, scope)
    end

    private def declared_name?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      return false unless node.is_a?(Crystal::Call) && node.obj.nil? && node.args.empty?
      return false if node.block || node.block_arg || node.named_args.try(&.present?)

      scope.request_declarations.includes?(node.name) && scope.find_variable(node.name).nil?
    end

    private def chain(node : Crystal::ASTNode, outermost = true) : {Crystal::ASTNode, Array(String)}?
      case node
      when Crystal::Var, Crystal::InstanceVar, Crystal::Cast, Crystal::NilableCast
        {node, Array(String).new}
      when Crystal::Call then call_chain(node, outermost)
      end
    end

    private def call_chain(call : Crystal::Call, outermost : Bool) : {Crystal::ASTNode, Array(String)}?
      return if call.block || call.block_arg || call.named_args.try(&.present?)
      return if !outermost && call.args.present?

      obj = call.obj
      return {call, Array(String).new} if obj.nil? && call.args.empty?
      return unless obj

      inner = chain(obj, false)
      inner.try { |base, members| {base, members + [call.name]} }
    end
  end

  class ParamSource < TaintSource
    getter name : String

    def initialize(@name : String)
    end

    def matches?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      return false unless node.is_a?(Crystal::Var) && node.name == name

      variable = scope.find_variable(name)
      !variable.nil? && variable.kind.parameter? && !variable.overwritten_before?(node)
    end

    def follows_overwrite?(node : Crystal::ASTNode, variable : AST::Variable) : Bool
      variable.name == name && variable.overwritten_before?(node)
    end
  end
end
