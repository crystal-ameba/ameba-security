module Ameba::Security::Flow
  abstract class TaintSource
    abstract def matches?(node : Crystal::ASTNode, frame : Frame) : Bool
  end

  class RequestSource < TaintSource
    PARAMETER_ROOTS = %w[params query_params route_params form_params cookies]
    REQUEST_ROOTS   = %w[request req]
    CONTEXT_ROOTS   = %w[env context ctx]

    REQUEST_MEMBERS = %w[
      params query_params query path resource headers cookies body
      form_params full_path hostname
    ]
    CONTEXT_METHODS = %w[
      fetch_query_params fetch_path_params fetch_json_params
      fetch_body_params fetch_file_params get_req_header
    ]

    ROUTE_NAMES = %w[get post put patch delete head options websocket route]

    TEXT_TYPE = "String"

    def initialize(@extra : CallPatternSet = CallPatternSet.new)
    end

    def matches?(node : Crystal::ASTNode, frame : Frame) : Bool
      return true if @extra.matches?(node) || routed_parameter?(node, frame)

      segments = segments(node)
      return false if segments.nil? || segments.empty? || assigned_local?(node, frame)

      root = segments.first
      case
      when root.in?(PARAMETER_ROOTS) then true
      when root.in?(REQUEST_ROOTS)   then request_member?(segments[1]?)
      when root.in?(CONTEXT_ROOTS)   then context_member?(segments)
      else                                false
      end
    end

    private def routed_parameter?(node : Crystal::ASTNode, frame : Frame) : Bool
      return false unless node.is_a?(Crystal::Var)

      binding = frame.lookup(node.name)
      return false unless binding && binding.kind.parameter?

      owner = binding.frame
      return false unless owner.annotations.any? { |candidate| route?(candidate) }

      definition = owner.node
      return false unless definition.is_a?(Crystal::Def)

      arg = definition.args.find { |candidate| candidate.name == node.name }
      !arg.nil? && text_restriction?(arg.restriction)
    end

    private def route?(candidate : Crystal::Annotation) : Bool
      candidate.path.names.last.downcase.in?(ROUTE_NAMES)
    end

    private def text_restriction?(restriction : Crystal::ASTNode?) : Bool
      restriction.nil? || mentions_text?(restriction)
    end

    private def mentions_text?(type : Crystal::ASTNode) : Bool
      case type
      when Crystal::Path    then type.names.last == TEXT_TYPE
      when Crystal::Union   then type.types.any? { |member| mentions_text?(member) }
      when Crystal::Generic then generic_arguments(type).any? { |argument| mentions_text?(argument) }
      else                       false
      end
    end

    private def generic_arguments(generic : Crystal::Generic) : Array(Crystal::ASTNode)
      named = generic.named_args.try(&.map(&.value)) || Array(Crystal::ASTNode).new
      generic.type_vars + named
    end

    private def assigned_local?(node : Crystal::ASTNode, frame : Frame) : Bool
      root = node
      while root.is_a?(Crystal::Call) && (obj = root.obj)
        root = obj
      end
      return false unless root.is_a?(Crystal::Var)

      binding = frame.lookup(root.name)
      !binding.nil? && binding.kind.local? && !binding.assignments.empty?
    end

    private def request_member?(name : String?) : Bool
      !name.nil? && name.in?(REQUEST_MEMBERS)
    end

    private def context_member?(segments : Array(String)) : Bool
      member = segments[1]?
      return false unless member

      case member
      when "params"  then true
      when "request" then request_member?(segments[2]?)
      else                member.in?(CONTEXT_METHODS)
      end
    end

    private def segments(node : Crystal::ASTNode, outermost = true) : Array(String)?
      case node
      when Crystal::Var         then [node.name]
      when Crystal::InstanceVar then [node.name.lchop('@')]
      when Crystal::Call        then call_segments(node, outermost)
      end
    end

    private def call_segments(call : Crystal::Call, outermost : Bool) : Array(String)?
      return if call.block || call.block_arg || call.named_args.try(&.present?)
      return if !outermost && call.args.present?

      obj = call.obj
      return [call.name] if obj.nil? && call.args.empty?
      return unless obj

      segments(obj, false).try(&.+([call.name]))
    end
  end

  class ParamSource < TaintSource
    getter name : String

    def initialize(@name : String)
    end

    def matches?(node : Crystal::ASTNode, frame : Frame) : Bool
      return false unless node.is_a?(Crystal::Var) && node.name == name

      frame.lookup(name).try(&.kind.parameter?) || false
    end
  end
end
