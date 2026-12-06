module Ameba::Rule::Security
  # A rule that disallows allocating memory with a size read from the input
  # that has no upper bound.
  #
  # A parser that trusts a length field lets a few bytes of input ask for
  # gigabytes of memory. The rule flags `Bytes.new`, `Slice.new`, `String.new`,
  # `Array.new`, `Pointer.malloc` and `read_string` when the size is read from
  # the input in the same method (`IO#read_bytes`, `IO::ByteFormat#decode`,
  # `Int.from_io`, a number parsed from a line read with `gets` or
  # `read_line`, or a method from `ReadMethods`), or when the buffer is filled
  # right after the allocation with the same size. A comparison with the size
  # that is not against the literal 0 or 1 (or an open range), `in?`, a
  # `Math.min` or `clamp` call, or a comparison with a name from `BoundNames`
  # counts as a bound when it comes before the allocation.
  #
  # This is an audit rule for libraries that decode data from outside and for
  # servers: it cannot see who controls the stream, so it reports nothing by
  # default. A buffer that is filled right after the allocation has medium
  # confidence, every other shape low confidence. The names in `ReadMethods`
  # and `BoundNames` are common names of decoder helpers and bounds, not
  # standard library methods, and a project can change them.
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
  #   MinConfidence: Low
  #   ReadMethods: [read_u32, read_i32, read_u64, read_i64, read_uint32, read_int32, read_varint, read_length, read_size]
  #   BoundNames: [max_]
  #   ExtraAllocators: []
  # ```
  #
  # Reference: [CWE-789](https://cwe.mitre.org/data/definitions/789.html)
  #
  # Docs: [IO](https://crystal-lang.org/api/latest/IO.html), [IO::ByteFormat](https://crystal-lang.org/api/latest/IO/ByteFormat.html), [Int](https://crystal-lang.org/api/latest/Int.html), [Slice](https://crystal-lang.org/api/latest/Slice.html)
  class UnboundedWireAllocation < Base
    properties do
      since_version "0.1.0"
      description "Disallows allocating memory with an unbounded size read from the input"
      read_methods %w[read_u32 read_i32 read_u64 read_i64 read_uint32 read_int32 read_varint read_length read_size], as: Array(String)
      bound_names %w[max_], as: Array(String)
      extra_allocators [] of String, as: Array(String)
    end

    MSG       = "Allocation size comes from the input without an upper bound; check it against a maximum first"
    MAYBE_MSG = "Allocation size may come from the input; check it against a maximum first"

    ALLOCATION_TYPES = %w[Bytes Slice String Array Pointer]
    NEW_TYPES        = %w[Bytes Slice String Array]
    POINTER_TYPE     = "Pointer"
    WIDE_INTEGERS    = %w[UInt32 Int32 UInt64 Int64 UInt128 Int128]
    NARROW_INTEGERS  = %w[UInt8 Int8 UInt16 Int16]
    BYTE_FORMATS     = %w[IO::ByteFormat::BigEndian IO::ByteFormat::LittleEndian IO::ByteFormat::NetworkEndian IO::ByteFormat::SystemEndian]
    NARROW_READS     = %w[read_byte]
    TEXT_READS       = %w[gets read_line]
    FILL_METHODS     = %w[read_fully read]
    COMPARISONS      = %w[> >= < <=]
    MEMBERSHIP       = "in?"
    TRIVIAL_LIMITS   = %w[0 1]
    SIZE_METHODS     = %w[size bytesize count digest_size]
    CONVERSION_START = "to_"
    NEW_METHOD       = "new"
    MALLOC_METHOD    = "malloc"
    READ_STRING      = "read_string"
    READ_BYTES       = "read_bytes"
    DECODE_METHOD    = "decode"
    FROM_IO_METHOD   = "from_io"
    STRING_TYPE      = "String"
    ARRAY_TYPE       = "Array"

    SANITIZERS      = Flow::CallPatternSet.new(%w[Math.min #min #clamp])
    NEUTRAL_METHODS = Flow::Tracer::NEUTRAL_METHODS.reject(&.starts_with?(CONVERSION_START))

    private record SizeForms, variables : Set(String), texts : Set(String)

    @[YAML::Field(ignore: true)]
    @extra_allocator_patterns : Flow::CallPatternSet?

    @[YAML::Field(ignore: true)]
    @wire_tracer : Flow::Tracer?

    @[YAML::Field(ignore: true)]
    @narrow_tracer : Flow::Tracer?

    @[YAML::Field(ignore: true)]
    @text_tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless size = size_argument(node, frame)
      return unless confidence = confidence_for(node, size, frame)
      return if bounded?(node, size, frame)

      report(source, node, confidence.medium? ? MSG : MAYBE_MSG, confidence)
    end

    private def size_argument(call : Crystal::Call, frame : Flow::Frame) : Crystal::ASTNode?
      return unless allocation?(call, frame)

      call.args.first?
    end

    private def allocation?(call : Crystal::Call, frame : Flow::Frame) : Bool
      return true if extra_allocator_patterns.matches?(call, frame)

      type = type_name(call.obj, frame)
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

    private def type_name(node : Crystal::ASTNode?, frame : Flow::Frame) : String?
      target = node.is_a?(Crystal::Generic) ? node.name : node
      ALLOCATION_TYPES.find { |name| Flow.constant_named?(target, name, frame) }
    end

    private def confidence_for(call : Crystal::Call, size : Crystal::ASTNode, frame : Flow::Frame) : Confidence?
      return if narrow_tracer.origin(size, frame)

      wire = wire_tracer.origin(size, frame)
      return Confidence::Low if wire.nil? && text_tracer.origin(size, frame)

      filled = fills_buffer?(call, size, frame)
      return Confidence::Medium if filled && (wire || untrusted_variable?(size, frame))
      return Confidence::Low if wire

      Confidence::Low if parameter?(call, size, frame)
    end

    private def tracer(*sources : Flow::TaintSource) : Flow::Tracer
      Flow::Tracer.new(sources.to_a.map(&.as(Flow::TaintSource)), SANITIZERS, NEUTRAL_METHODS)
    end

    private def parameter?(call : Crystal::Call, size : Crystal::ASTNode, frame : Flow::Frame) : Bool
      return false if type_name(call.obj, frame) == ARRAY_TYPE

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
      return true if Flow.constant?(value, frame) || SANITIZERS.matches?(value, frame) || value.is_a?(Crystal::InstanceVar)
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

    private def bounded?(allocation : Crystal::Call, size : Crystal::ASTNode, frame : Flow::Frame) : Bool
      forms = SizeForms.new(Set(String).new, Set{size.to_s})
      expand_variables(size, frame, forms)
      collect(frame.unit.node).calls.any? { |call| bound_check?(call, forms, allocation, frame) }
    end

    private def expand_variables(node : Crystal::ASTNode, frame : Flow::Frame, forms : SizeForms) : Nil
      collect(node).variables.each do |name|
        next unless forms.variables.add?(name)

        frame.lookup(name).try(&.assignments.each do |assignment|
          forms.texts << assignment.value.to_s
          expand_variables(assignment.value, assignment.frame, forms)
        end)
      end
    end

    private def bound_check?(call : Crystal::Call, forms : SizeForms, allocation : Crystal::Call, frame : Flow::Frame) : Bool
      return false unless call.name.in?(COMPARISONS) || call.name == MEMBERSHIP
      return false unless guards?(call, allocation, frame)

      operands = call.args.dup
      call.obj.try { |obj| operands << obj }
      return true if operands.any? { |operand| collect(operand).names.any? { |name| bound_name?(name) } }

      limits = operands.reject { |operand| sized?(operand, forms) }
      limits.size < operands.size && limits.none? { |limit| trivial_limit?(limit) }
    end

    private def guards?(check : Crystal::Call, allocation : Crystal::Call, frame : Flow::Frame) : Bool
      return true if precedes?(check, allocation)

      frame.ancestors.any? do |ancestor|
        (ancestor.is_a?(Crystal::If) || ancestor.is_a?(Crystal::Unless)) && collect(ancestor.cond).calls.any?(&.same?(check))
      end
    end

    private def precedes?(check : Crystal::Call, allocation : Crystal::Call) : Bool
      first = check.location
      second = allocation.location
      return true unless first && second

      {first.line_number, first.column_number} < {second.line_number, second.column_number}
    end

    private def sized?(operand : Crystal::ASTNode, forms : SizeForms) : Bool
      forms.texts.includes?(operand.to_s) || collect(operand).variables.intersects?(forms.variables)
    end

    private def trivial_limit?(limit : Crystal::ASTNode) : Bool
      case limit
      when Crystal::NumberLiteral then limit.value.in?(TRIVIAL_LIMITS)
      when Crystal::RangeLiteral  then limit.to.is_a?(Crystal::Nop)
      else                             false
      end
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

    private def text_tracer : Flow::Tracer
      @text_tracer ||= tracer(TextSource.new)
    end

    private def extra_allocator_patterns : Flow::CallPatternSet
      @extra_allocator_patterns ||= Flow::CallPatternSet.from_config(extra_allocators)
    end

    private class NameCollector < Crystal::Visitor
      getter variables = Set(String).new
      getter names = Set(String).new
      getter calls = Array(Crystal::Call).new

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

      def visit(node : Crystal::ASTNode) : Bool
        true
      end
    end

    private class ReadSource < Flow::TaintSource
      def initialize(@read_methods : Array(String), @integers : Array(String))
      end

      def matches?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
        return false unless node.is_a?(Crystal::Call)

        node.name.in?(@read_methods) || binary_read?(node, frame)
      end

      private def binary_read?(call : Crystal::Call, frame : Flow::Frame) : Bool
        case call.name
        when READ_BYTES     then integer?(call.args.first?, frame)
        when DECODE_METHOD  then integer?(call.args.first?, frame) && byte_format?(call.obj, frame)
        when FROM_IO_METHOD then @integers.any? { |name| Flow.constant_named?(call.obj, name, frame) }
        else                     false
        end
      end

      private def integer?(node : Crystal::ASTNode?, frame : Flow::Frame) : Bool
        @integers.any? { |name| Flow.constant_named?(node, name, frame) }
      end

      private def byte_format?(node : Crystal::ASTNode?, frame : Flow::Frame) : Bool
        BYTE_FORMATS.any? { |name| Flow.constant_named?(node, name, frame) }
      end
    end

    private class TextSource < Flow::TaintSource
      def matches?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
        node.is_a?(Crystal::Call) && node.name.in?(TEXT_READS)
      end
    end
  end
end
