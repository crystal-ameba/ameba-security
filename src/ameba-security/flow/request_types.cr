module Ameba::Security::Flow
  module RequestTypes
    TEXT = "String"

    SCALARS = %w[
      Int Int8 Int16 Int32 Int64 Int128 UInt8 UInt16 UInt32 UInt64 UInt128
      Float Float32 Float64 Number Bool UUID Time Nil
    ]

    SEQUENCES = %w[Array Set Deque Slice Bytes StaticArray Tuple Enumerable Indexable Iterator]

    def self.text?(type : Crystal::ASTNode?) : Bool
      type.nil? || mentions_text?(type)
    end

    def self.scalar?(type : Crystal::ASTNode?) : Bool
      case type
      when Crystal::Path    then type.names.size == 1 && type.names.first.in?(SCALARS)
      when Crystal::Union   then type.types.all? { |member| scalar?(member) }
      when Crystal::Generic then type.type_vars.all? { |argument| scalar?(argument) }
      else                       false
      end
    end

    # A type around a scalar can hold text too: `Attribute(Int32)` keeps the text that it was read from.
    def self.plain_scalar?(type : Crystal::ASTNode) : Bool
      scalar?(type) && !NodeFinder.found_in?(type, &.is_a?(Crystal::Generic))
    end

    def self.sequence?(type : Crystal::ASTNode?) : Bool
      type.is_a?(Crystal::Path) && type.names.size == 1 && type.names.first.in?(SEQUENCES)
    end

    private def self.mentions_text?(type : Crystal::ASTNode) : Bool
      case type
      when Crystal::Path    then type.names == [TEXT]
      when Crystal::Union   then type.types.any? { |member| mentions_text?(member) }
      when Crystal::Generic then generic_arguments(type).any? { |argument| mentions_text?(argument) }
      else                       false
      end
    end

    private def self.generic_arguments(generic : Crystal::Generic) : Array(Crystal::ASTNode)
      named = generic.named_args.try(&.map(&.value)) || Array(Crystal::ASTNode).new
      generic.type_vars + named
    end
  end
end
