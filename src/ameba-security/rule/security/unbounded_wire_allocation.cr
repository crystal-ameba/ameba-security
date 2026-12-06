module Ameba::Rule::Security
  # A rule that disallows allocating memory with a size read from the input
  # that has no upper bound.
  #
  # A parser that trusts a length field lets a few bytes of input ask for
  # gigabytes of memory. The rule flags `Bytes.new`, `Slice.new`, `String.new`,
  # `Array.new`, `Pointer.malloc` and `read_string` when the size is read from
  # the input in the same method, or when the buffer is filled right after the
  # allocation with the same size. A comparison with the size, `in?`, a
  # `Math.min` or `clamp` call, or a name that starts with `max_` counts as a
  # bound.
  #
  # For example, this is considered invalid:
  #
  # ```
  # length = io.read_bytes(UInt32, IO::ByteFormat::BigEndian)
  # data = Bytes.new(length)
  # io.read_fully(data)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # length = io.read_bytes(UInt32, IO::ByteFormat::BigEndian)
  # raise "Chunk is too large" if length > MAX_CHUNK_SIZE
  # data = Bytes.new(length)
  # io.read_fully(data)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/UnboundedWireAllocation:
  #   Enabled: true
  #   MinConfidence: High
  #   ReadMethods: [read_u32, read_i32, read_u64, read_i64, read_uint32, read_int32, read_varint, read_length, read_size]
  #   BoundNames: [max_]
  #   ExtraAllocators: []
  # ```
  #
  # Reference: [CWE-789](https://cwe.mitre.org/data/definitions/789.html)
  class UnboundedWireAllocation < Base
    properties do
      since_version "0.1.0"
      description "Disallows allocating memory with an unbounded size read from the input"
      read_methods %w[read_u32 read_i32 read_u64 read_i64 read_uint32 read_int32 read_varint read_length read_size], as: Array(String)
      bound_names %w[max_], as: Array(String)
      extra_allocators [] of String, as: Array(String)
    end

    MSG        = "Allocation size comes from the input without an upper bound; check it against a maximum first"
    MSG_MEDIUM = "Allocation size may come from the input; check it against a maximum first"

    NEW_TYPES        = %w[Bytes Slice String Array]
    POINTER_TYPE     = "Pointer"
    WIDE_INTEGERS    = %w[UInt32 Int32 UInt64 Int64 UInt128 Int128]
    NARROW_INTEGERS  = %w[UInt8 Int8 UInt16 Int16]
    NARROW_READS     = %w[read_byte read_u8 read_i8 read_u16 read_i16 read_uint8 read_int8 read_uint16 read_int16]
    FILL_METHODS     = %w[read_fully read]
    COMPARISONS      = %w[> >= < <=]
    MEMBERSHIP       = "in?"
    SIZE_METHODS     = %w[size bytesize count digest_size]
    CONVERSION_START = "to_"
    HELPER_PREFIX    = "read_"
    BYTE_FORMAT      = "ByteFormat"
    NEW_METHOD       = "new"
    MALLOC_METHOD    = "malloc"
    READ_STRING      = "read_string"
    READ_BYTES       = "read_bytes"
    DECODE_METHOD    = "decode"
    STRING_TYPE      = "String"
    ARRAY_TYPE       = "Array"
    SELF_NAME        = "self"

    SANITIZERS      = Flow::CallPatternSet.new(%w[Math.min #min #clamp])
    NEUTRAL_METHODS = Flow::Tracer::NEUTRAL_METHODS.reject(&.starts_with?(CONVERSION_START))

    @[YAML::Field(ignore: true)]
    @extra_allocator_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @wire_tracer : Flow::Tracer?

    @[YAML::Field(ignore: true)]
    @narrow_tracer : Flow::Tracer?

    protected def examine(source : Source) : Nil
      helpers = collect(source.ast).defs.select(&.starts_with?(HELPER_PREFIX)).to_set
      Flow::Visitor.new(source.ast) do |node, frame|
        check(source, node, frame, helpers) if node.is_a?(Crystal::Call)
      end
    end

    private def check(source : Source, call : Crystal::Call, frame : Flow::Frame, helpers : Set(String)) : Nil
      size = size_argument(call)
      return unless size

      confidence = confidence_for(call, size, frame, helpers)
      return unless confidence
      return if bounded?(size, frame)

      report(source, call, confidence.high? ? MSG : MSG_MEDIUM, confidence)
    end

    private def size_argument(call : Crystal::Call) : Crystal::ASTNode?
      return unless allocation?(call)

      call.args.first?
    end

    private def allocation?(call : Crystal::Call) : Bool
      return true if extra_allocator_patterns.matches?(call)

      type = type_name(call.obj)
      case call.name
      when NEW_METHOD    then type.in?(NEW_TYPES) && size_arguments?(call, type)
      when MALLOC_METHOD then type == POINTER_TYPE && call.args.size == 1
      when READ_STRING   then !call.obj.nil? && call.args.size == 1
      else                    false
      end
    end

    private def size_arguments?(call : Crystal::Call, type : String?) : Bool
      return !call.block.nil? && call.args.size == 1 if type == STRING_TYPE

      call.args.size == 1 || (type == ARRAY_TYPE && call.args.size == 2)
    end

    private def type_name(node : Crystal::ASTNode?) : String?
      case node
      when Crystal::Path    then node.names.last
      when Crystal::Generic then type_name(node.name)
      end
    end

    private def confidence_for(call : Crystal::Call, size : Crystal::ASTNode, frame : Flow::Frame, helpers : Set(String)) : Confidence?
      return if narrow_tracer.origin(size, frame)

      filled = fills_buffer?(call, size, frame)
      wire = wire_tracer.origin(size, frame)
      return Confidence::High if filled && (wire || untrusted_variable?(size, frame))
      return Confidence::Medium if wire || tracer(HelperSource.new(helpers)).origin(size, frame)

      Confidence::Medium if parameter?(call, size, frame)
    end

    private def tracer(*sources : Flow::TaintSource) : Flow::Tracer
      Flow::Tracer.new(sources.to_a.map(&.as(Flow::TaintSource)), SANITIZERS, NEUTRAL_METHODS)
    end

    private def parameter?(call : Crystal::Call, size : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false if type_name(call.obj) == ARRAY_TYPE

      size.is_a?(Crystal::Var) && frame.lookup(size.name).try(&.kind.parameter?) == true
    end

    private def fills_buffer?(call : Crystal::Call, size : Crystal::ASTNode, frame : Flow::Frame) : Bool
      names = collect(size).variables
      block = call.block
      return fills?(block.body, names) if block

      statement = next_statement(call, frame)
      return false unless statement

      assigned_name(frame).try { |name| names << name }
      fills?(statement, names)
    end

    private def untrusted_variable?(var : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false unless var.is_a?(Crystal::Var)

      binding = frame.lookup(var.name)
      return false unless binding && (binding.kind.local? || binding.kind.parameter?)

      binding.assignments.any? { |assignment| !derived_from_collection?(assignment.value, assignment.frame) }
    end

    private def derived_from_collection?(value : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return true if Flow.constant?(value, frame) || SANITIZERS.matches?(value) || value.is_a?(Crystal::InstanceVar)
      return false unless value.is_a?(Crystal::Call)
      return true if value.name.in?(SIZE_METHODS)

      obj = value.obj
      !obj.nil? && value.name.starts_with?(CONVERSION_START) && derived_from_collection?(obj, frame)
    end

    private def fills?(node : Crystal::ASTNode, names : Set(String)) : Bool
      collect(node).calls.any? do |call|
        call.name.in?(FILL_METHODS) && call.args.any? { |arg| collect(arg).variables.intersects?(names) }
      end
    end

    private def next_statement(call : Crystal::Call, frame : Flow::Frame) : Crystal::ASTNode?
      enclosing = frame.enclosing
      index = enclosing.rindex(&.is_a?(Crystal::Expressions))
      return unless index

      trailing = enclosing[(index + 1)..]
      return unless trailing.empty? || (trailing.size == 1 && trailing.first.is_a?(Crystal::Assign))

      statements = enclosing[index].as(Crystal::Expressions).expressions
      position = statements.index(&.same?(trailing.first? || call))
      position.try { |found| statements[found + 1]? }
    end

    private def assigned_name(frame : Flow::Frame) : String?
      case assign = frame.enclosing.last?
      when Crystal::Assign
        target = assign.target
        target.is_a?(Crystal::Var) ? target.name : nil
      end
    end

    private def bounded?(size : Crystal::ASTNode, frame : Flow::Frame) : Bool
      sizes = Set(String).new
      expand_variables(size, frame, sizes)
      collect(frame.root.node).calls.any? { |call| bound_check?(call, sizes) }
    end

    private def expand_variables(node : Crystal::ASTNode, frame : Flow::Frame, names : Set(String)) : Nil
      collect(node).variables.each do |name|
        next unless names.add?(name)

        frame.lookup(name).try(&.assignments.each { |assignment| expand_variables(assignment.value, assignment.frame, names) })
      end
    end

    private def bound_check?(call : Crystal::Call, sizes : Set(String)) : Bool
      return false unless call.name.in?(COMPARISONS) || call.name == MEMBERSHIP

      operands = call.args.dup
      call.obj.try { |obj| operands << obj }
      operands.any? { |operand| bounds?(operand, sizes) }
    end

    private def bounds?(operand : Crystal::ASTNode, sizes : Set(String)) : Bool
      collected = collect(operand)
      collected.variables.intersects?(sizes) || collected.names.any? { |name| bound_name?(name) }
    end

    private def bound_name?(name : String) : Bool
      bound_names.any? { |prefix| name.starts_with?(prefix) }
    end

    private def collect(node : Crystal::ASTNode) : NameCollector
      collector = NameCollector.new
      node.accept(collector)
      collector
    end

    private def wire_tracer : Flow::Tracer
      @wire_tracer ||= tracer(ReadSource.new(read_methods, WIDE_INTEGERS))
    end

    private def narrow_tracer : Flow::Tracer
      @narrow_tracer ||= tracer(ReadSource.new(NARROW_READS, NARROW_INTEGERS))
    end

    private def extra_allocator_patterns : Flow::CallPatternSet
      @extra_allocator_patterns ||= Flow::CallPatternSet.from_config(extra_allocators)
    end

    private class NameCollector < Crystal::Visitor
      getter variables = Set(String).new
      getter names = Set(String).new
      getter calls = Array(Crystal::Call).new
      getter defs = Set(String).new

      def visit(node : Crystal::Var) : Bool
        variables << node.name
        names << node.name
        false
      end

      def visit(node : Crystal::InstanceVar) : Bool
        names << node.name.lchop('@')
        false
      end

      def visit(node : Crystal::Call) : Bool
        calls << node
        names << node.name
        true
      end

      def visit(node : Crystal::Def) : Bool
        defs << node.name
        true
      end

      def visit(node : Crystal::ASTNode) : Bool
        true
      end
    end

    private class ReadSource < Flow::TaintSource
      def initialize(@read_methods : Array(String), @integers : Array(String))
      end

      def matches?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
        return false unless node.is_a?(Crystal::Call)

        node.name.in?(@read_methods) || binary_read?(node)
      end

      private def binary_read?(call : Crystal::Call) : Bool
        return false unless wide_integer?(call.args.first?)

        call.name == READ_BYTES || (call.name == DECODE_METHOD && byte_format?(call.obj))
      end

      private def wide_integer?(node : Crystal::ASTNode?) : Bool
        node.is_a?(Crystal::Path) && node.names.last.in?(@integers)
      end

      private def byte_format?(node : Crystal::ASTNode?) : Bool
        node.is_a?(Crystal::Path) && node.names.includes?(BYTE_FORMAT)
      end
    end

    private class HelperSource < Flow::TaintSource
      def initialize(@names : Set(String))
      end

      def matches?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
        return false unless node.is_a?(Crystal::Call) && node.name.in?(@names)

        receiver = node.obj
        receiver.nil? || (receiver.is_a?(Crystal::Var) && receiver.name == SELF_NAME)
      end
    end
  end
end
