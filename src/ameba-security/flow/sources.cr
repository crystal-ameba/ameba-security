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

    def matches?(node : Crystal::ASTNode, frame : Frame) : Bool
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
