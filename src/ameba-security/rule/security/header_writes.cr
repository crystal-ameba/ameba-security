module Ameba::Rule::Security
  module HeaderWrites
    alias Flow = Ameba::Security::Flow

    SINGLE_METHODS = %w[[]= add add?]
    MERGE_METHOD   = "merge!"
    HEADERS        = "headers"
    MAX_DEPTH      = 8

    record Write, name : Crystal::ASTNode, value : Crystal::ASTNode do
      def text(frame : Flow::Frame) : String?
        resolved = frame.constants.resolve(name)
        resolved.value if resolved.is_a?(Crystal::StringLiteral)
      end
    end

    def self.of(call : Crystal::Call, frame : Flow::Frame) : Array(Write)
      receiver = call.obj
      return Array(Write).new unless receiver && headers?(receiver, frame, 0)

      case call.name
      when .in?(SINGLE_METHODS) then single(call)
      when MERGE_METHOD         then merged(call)
      else                           Array(Write).new
      end
    end

    def self.headers?(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32) : Bool
      return false if depth > MAX_DEPTH

      case node
      when Crystal::Call then headers_call?(node, frame)
      when Crystal::Var  then headers_variable?(node, frame, depth)
      else
        false
      end
    end

    private def self.headers_call?(call : Crystal::Call, frame : Flow::Frame) : Bool
      receiver = call.obj
      call.name == HEADERS && call.args.empty? && !receiver.nil? && Flow::Roots.response?(receiver, frame)
    end

    private def self.headers_variable?(variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : Bool
      assignments = frame.lookup(variable.name).try(&.assignments) || Array(Flow::Assignment).new
      !assignments.empty? && assignments.all? { |assignment| headers?(assignment.value, assignment.frame, depth + 1) }
    end

    private def self.single(call : Crystal::Call) : Array(Write)
      return Array(Write).new unless call.args.size == 2

      [Write.new(call.args[0], call.args[1])]
    end

    private def self.merged(call : Crystal::Call) : Array(Write)
      literal = call.args.first?
      case literal
      when Crystal::HashLiteral       then literal.entries.map { |entry| Write.new(entry.key, entry.value) }
      when Crystal::NamedTupleLiteral then literal.entries.map { |entry| Write.new(Crystal::StringLiteral.new(entry.key), entry.value) }
      else
        Array(Write).new
      end
    end
  end
end
