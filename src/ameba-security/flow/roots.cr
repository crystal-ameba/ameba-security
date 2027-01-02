module Ameba::Security::Flow
  module Roots
    enum Kind
      Context
      Request
      Response
      Parameters
    end

    CONTEXT_TYPES = %w[HTTP::Server::Context]
    REQUEST_TYPES = %w[
      HTTP::Request Athena::HTTP::Request AHTTP::Request Athena::Framework::Request ATH::Request Marten::HTTP::Request
    ]
    RESPONSE_TYPES = %w[
      HTTP::Server::Response Athena::HTTP::Response AHTTP::Response Athena::Framework::Response ATH::Response
      Marten::HTTP::Response
    ]

    PARAMETER_ROOTS = %w[params query_params route_params form_params cookies]
    REQUEST_ROOTS   = %w[request req]
    CONTEXT_ROOTS   = %w[env context ctx]
    RESPONSE_ROOTS  = %w[response]

    CONTROLLER_ACCESSORS = %w[form_data files]

    HANDLER_ANCESTORS = %w[HTTP::Handler Kemal::HandlerInterface Kemal::Handler Amber::Pipe::Base Grip::Handlers::Base]
    HANDLER_METHOD    = "call"

    GRIP_CONTROLLERS = %w[Grip::Controllers::HTTP Grip::Controllers::Exception Grip::Controllers::WebSocket Grip::Controllers::ServerSent]
    GRIP_CONTEXT     = "Context"

    SERVER_TYPE     = "HTTP::Server"
    SERVER_BUILDER  = "new"
    ROUTE_CALLS     = %w[get post put patch delete options query]
    SOCKET_ROUTES   = %w[ws sse]
    ERROR_CALL      = "error"
    FILTER_CALL     = /\A(?:before|after)_(?:get|post|put|patch|delete|options|query|all)\z/
    NOT_NIL         = "not_nil!"
    REQUEST_MEMBER  = "request"
    RESPONSE_MEMBER = "response"
    MAX_DEPTH       = 16

    def self.context?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      kind(node, scope) == Kind::Context
    end

    def self.request?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      kind(node, scope) == Kind::Request
    end

    def self.response?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      kind(node, scope) == Kind::Response
    end

    def self.kind(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32 = 0) : Kind?
      return if depth > MAX_DEPTH

      case node
      when Crystal::Var         then variable_kind(node, scope, depth)
      when Crystal::InstanceVar then instance_kind(node.name, scope, depth)
      when Crystal::Call        then call_kind(node, scope, depth)
      when Crystal::Cast        then type_kind(node.to, scope) || kind(node.obj, scope, depth + 1)
      when Crystal::NilableCast then type_kind(node.to, scope) || kind(node.obj, scope, depth + 1)
      when Crystal::Assign      then kind(node.value, scope, depth + 1)
      end
    end

    def self.handed_in?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      case node
      when Crystal::Var         then handed_in_variable?(node, scope)
      when Crystal::InstanceVar then instance_kind(node.name, scope, 0) == Kind::Parameters
      when Crystal::Call        then handed_in_member?(node, scope)
      when Crystal::Cast        then type_kind(node.to, scope).nil? && handed_in?(node.obj, scope)
      when Crystal::NilableCast then type_kind(node.to, scope).nil? && handed_in?(node.obj, scope)
      else                           false
      end
    end

    def self.type_kind(type : Crystal::ASTNode?, scope : AST::Scope) : Kind?
      case type
      when Crystal::Path
        return Kind::Context if scope.request_declarations.descends_from?(GRIP_CONTROLLERS) && type.names == [GRIP_CONTEXT]

        {Kind::Context => CONTEXT_TYPES, Kind::Request => REQUEST_TYPES, Kind::Response => RESPONSE_TYPES}.each do |kind, names|
          return kind if names.any? { |name| scope.constants.named?(type, name) }
        end
      when Crystal::Union
        type.types.each do |member|
          found = type_kind(member, scope)
          return found if found
        end
      end
    end

    def self.name_kind(name : String) : Kind?
      case name
      when .in?(PARAMETER_ROOTS) then Kind::Parameters
      when .in?(REQUEST_ROOTS)   then Kind::Request
      when .in?(CONTEXT_ROOTS)   then Kind::Context
      when .in?(RESPONSE_ROOTS)  then Kind::Response
      end
    end

    private def self.variable_kind(node : Crystal::Var, scope : AST::Scope, depth : Int32) : Kind?
      variable = scope.find_variable(node.name)
      return name_kind(node.name) unless variable

      case variable.kind
      in .parameter?, .block_parameter? then parameter_kind(variable, scope)
      in .local?                        then local_kind(variable, depth)
      end
    end

    private def self.handed_in_variable?(node : Crystal::Var, scope : AST::Scope) : Bool
      variable = scope.find_variable(node.name)
      return false unless variable && (variable.kind.parameter? || variable.kind.block_parameter?)

      parameter_kind(variable, scope) == Kind::Parameters
    end

    private def self.handed_in_member?(call : Crystal::Call, scope : AST::Scope) : Bool
      scope.own_member?(call) && call_kind(call, scope, 0) == Kind::Parameters
    end

    private def self.parameter_kind(variable : AST::Variable, scope : AST::Scope) : Kind?
      type = declared_type(variable)
      return typed_name_kind(variable.name, type, variable.scope) if type

      position_kind(variable) || name_kind(variable.name)
    end

    private def self.typed_name_kind(name : String, type : Crystal::ASTNode, scope : AST::Scope) : Kind?
      documented = type_kind(type, scope)
      return documented if documented

      Kind::Parameters if name_kind(name) == Kind::Parameters && maps_names?(type)
    end

    private def self.maps_names?(type : Crystal::ASTNode) : Bool
      case type
      when Crystal::Union   then type.types.any? { |member| maps_names?(member) }
      when Crystal::Generic then !RequestTypes.sequence?(type.name)
      when Crystal::Path    then !(type.names == [RequestTypes::TEXT] || RequestTypes.scalar?(type) || RequestTypes.sequence?(type))
      else                       true
      end
    end

    private def self.declared_type(variable : AST::Variable) : Crystal::ASTNode?
      owner = variable.scope.node
      args = case owner
             when Crystal::Def         then owner.args
             when Crystal::ProcLiteral then owner.def.args
             end
      args.try(&.find { |arg| arg.name == variable.name }).try(&.restriction)
    end

    private def self.local_kind(variable : AST::Variable, depth : Int32) : Kind?
      return name_kind(variable.name.lchop('@')) if variable.assignments.empty?
      return unless variable.assignments.size == 1

      assignment = variable.assignments.first
      found = kind(assignment.value, assignment.scope, depth + 1)
      found unless found.nil? || found.parameters?
    end

    private def self.instance_kind(name : String, scope : AST::Scope, depth : Int32) : Kind?
      type = scope.request_declarations.instance_types[name]?
      declared = type_kind(type, scope)
      return declared if declared

      variable = scope.find_variable(name)
      return local_kind(variable, depth) if variable && !variable.assignments.empty?
      return typed_name_kind(name.lchop('@'), type, scope) if type

      name_kind(name.lchop('@'))
    end

    private def self.call_kind(call : Crystal::Call, scope : AST::Scope, depth : Int32) : Kind?
      return if call.block || call.block_arg || !call.args.empty?

      obj = call.obj
      return receiverless_kind(call, scope, depth) unless obj

      case call.name
      when REQUEST_MEMBER  then Kind::Request if kind(obj, scope, depth + 1) == Kind::Context
      when RESPONSE_MEMBER then Kind::Response if kind(obj, scope, depth + 1) == Kind::Context
      when NOT_NIL         then kind(obj, scope, depth + 1)
      end
    end

    private def self.receiverless_kind(call : Crystal::Call, scope : AST::Scope, depth : Int32) : Kind?
      return if scope.find_variable(call.name)

      variable = scope.accessor_variable(call)
      return instance_kind(variable, scope, depth) if variable
      return method_kind(call, scope) if scope.own_method?(call)

      return Kind::Parameters if call.name.in?(CONTROLLER_ACCESSORS) && !class_method?(scope)

      name_kind(call.name)
    end

    # An accessor of a controller is a method of the instance, so a class method does not reach it.
    private def self.class_method?(scope : AST::Scope) : Bool
      definition = scope.root.node
      definition.is_a?(Crystal::Def) && !definition.receiver.nil?
    end

    private def self.method_kind(call : Crystal::Call, scope : AST::Scope) : Kind?
      type = scope.request_declarations.method_type(call.name)
      return typed_name_kind(call.name, type, scope) if type

      name_kind(call.name)
    end

    private def self.position_kind(variable : AST::Variable) : Kind?
      case variable.kind
      when .block_parameter? then block_position_kind(variable)
      when .parameter?       then Kind::Context if handler_parameter?(variable)
      end
    end

    private def self.handler_parameter?(variable : AST::Variable) : Bool
      definition = variable.scope.node
      return false unless definition.is_a?(Crystal::Def) && definition.name == HANDLER_METHOD

      definition.args.first?.try(&.name) == variable.name && variable.scope.request_declarations.descends_from?(HANDLER_ANCESTORS)
    end

    private def self.block_position_kind(variable : AST::Variable) : Kind?
      owner = variable.owner
      block = owner.try(&.block)
      return unless owner && block

      index = block.args.index { |arg| arg.name == variable.name }
      Kind::Context if index && context_position?(owner, index, variable.scope)
    end

    private def self.context_position?(call : Crystal::Call, index : Int32, scope : AST::Scope) : Bool
      obj = call.obj
      return call.name == SERVER_BUILDER && index == 0 && scope.constants.named?(obj, SERVER_TYPE) if obj

      literal = call.args.first?.is_a?(Crystal::StringLiteral)
      case call.name
      when .in?(ROUTE_CALLS)   then literal && index == 0
      when .in?(SOCKET_ROUTES) then literal && index == 1
      when ERROR_CALL          then index == 0
      else                          FILTER_CALL.matches?(call.name) && index == 0
      end
    end
  end
end
