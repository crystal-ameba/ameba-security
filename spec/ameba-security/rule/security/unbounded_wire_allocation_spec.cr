require "../../../spec_helper"

module Ameba::Rule::Security
  describe UnboundedWireAllocation do
    msg = UnboundedWireAllocation::MSG
    medium_msg = UnboundedWireAllocation::MSG_MEDIUM
    subject = UnboundedWireAllocation.new
    medium = UnboundedWireAllocation.from_yaml("MinConfidence: Medium")
    custom_reads = UnboundedWireAllocation.from_yaml("MinConfidence: Medium\nReadMethods: [read_len]")
    custom_bounds = UnboundedWireAllocation.from_yaml("BoundNames: [limit_]")
    extra = UnboundedWireAllocation.from_yaml("MinConfidence: Medium\nExtraAllocators: [Arena.reserve]")

    describe "read-then-fill idiom" do
      it "flags a string built from a local length" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def read_text(io)
            n = header.length
            text = String.new(n) do |buffer|
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              io.read_fully(Slice.new(buffer, n))
              {n, 0}
            end
          end
          CRYSTAL
      end

      it "flags bytes filled by the next statement" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def read_chunk(io)
            count = header.length
            data = Bytes.new(count)
                 # ^^^^^^^^^^^^^^^^ error: %{msg}
            io.read_fully(data)
            data
          end
          CRYSTAL
      end

      it "flags a slice filled by the next statement" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def read_chunk(io)
            count = header.length
            data = Slice(UInt8).new(count)
                 # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            io.read(data)
            data
          end
          CRYSTAL
      end

      it "flags a parameter that is reassigned from a conversion" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def read_chunk(size)
            size = size.to_u32
            data = Bytes.new(size)
                 # ^^^^^^^^^^^^^^^ error: %{msg}
            @io.read_fully(data)
          end
          CRYSTAL
      end

      it "reports a parameter size that is filled right after as medium" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          def read_chunk(io, count)
            data = Bytes.new(count)
                 # ^^^^^^^^^^^^^^^^ error: %{msg}
            io.read_fully(data)
          end
          CRYSTAL

        expect_no_issues subject, <<-CRYSTAL
          def read_chunk(io, count)
            data = Bytes.new(count)
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "allows an allocation that is not filled from the input" do
        expect_no_issues subject, <<-CRYSTAL
          def build(count)
            data = Bytes.new(count)
            data.fill(0_u8)
            data
          end
          CRYSTAL
      end

      it "allows a size read as a single byte" do
        expect_no_issues subject, <<-CRYSTAL
          def read_block(io)
            size = io.read_byte || 0_u8
            block = Bytes.new(size)
            io.read_fully(block)
          end
          CRYSTAL
      end

      it "allows a size from a digest size" do
        expect_no_issues subject, <<-CRYSTAL
          def read_hash(io)
            digest_size = Digest::SHA256.new.digest_size
            digest = Bytes.new(digest_size)
            io.read_fully(digest)
          end
          CRYSTAL
      end

      it "allows a size that comes from an instance variable" do
        expect_no_issues subject, <<-CRYSTAL
          def read_chunk(io, size = nil)
            size ||= @chunk_size
            buffer = Bytes.new(size)
            io.read(buffer)
          end
          CRYSTAL
      end

      it "allows a string made from bytes" do
        expect_no_issues subject, <<-CRYSTAL
          def text(bytes)
            String.new(bytes)
          end
          CRYSTAL
      end
    end

    describe "size from the wire" do
      it "flags a filled buffer sized from a 32-bit integer" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def parse(io)
            length = io.read_bytes(UInt32, IO::ByteFormat::BigEndian)
            data = Bytes.new(length + 8)
                 # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            io.read_fully(data)
            data
          end
          CRYSTAL
      end

      it "flags a filled buffer sized from a 64-bit integer through a conversion" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def parse(io)
            length = io.read_bytes(Int64).to_i
            data = Bytes.new(length)
                 # ^^^^^^^^^^^^^^^^^ error: %{msg}
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "flags a filled buffer sized from a decoded integer" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def parse(io, header)
            length = IO::ByteFormat::LittleEndian.decode(UInt32, header[0, 4])
            data = Bytes.new(length)
                 # ^^^^^^^^^^^^^^^^^ error: %{msg}
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "flags a filled buffer sized from a configured read method" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def parse(io)
            length = io.read_varint
            data = Slice(UInt8).new(length)
                 # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "reports an array sized from the wire as medium" do
        expect_no_issues subject, <<-CRYSTAL
          def parse(io)
            count = io.read_bytes(Int32)
            items = Array(Int32).new(count)
          end
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          def parse(io)
            count = io.read_bytes(Int32)
            items = Array(Int32).new(count)
                  # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports an unfilled buffer sized from the wire as medium" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          def parse(io)
            length = io.read_bytes(UInt32)
            Bytes.new(length)
          # ^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports a pointer allocation sized from the wire as medium" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          def parse(io)
            length = io.read_bytes(UInt32)
            Pointer(UInt8).malloc(length)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports a string read sized from the wire as medium" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          def parse(io)
            text = io.read_string(io.read_u32)
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows a size read as an 8-bit or 16-bit integer" do
        expect_no_issues medium, <<-CRYSTAL
          def parse(io)
            small = io.read_bytes(UInt8)
            wider = io.read_bytes(UInt16, IO::ByteFormat::BigEndian)
            a = Bytes.new(small)
            b = Bytes.new(wider)
            io.read_fully(a)
            io.read_fully(b)
          end
          CRYSTAL
      end

      it "allows a size derived from a stream limited by a wide read" do
        expect_no_issues medium, <<-CRYSTAL
          def parse(io)
            length = io.read_bytes(Int32)
            limited = IO::Sized.new(io, length - 4)
            total = limited.read_bytes(Int16)
            Array.new(total) { limited.read_bytes(Int16) }
          end
          CRYSTAL
      end

      it "uses the configured read methods" do
        expect_issue custom_reads, <<-CRYSTAL, msg: medium_msg
          def parse(io)
            length = io.read_len
            Array(Int32).new(length)
          # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL

        expect_no_issues custom_reads, <<-CRYSTAL
          def parse(io)
            length = io.read_u32
            Array(Int32).new(length)
          end
          CRYSTAL
      end
    end

    describe "exclusions" do
      it "allows literals and constants" do
        expect_no_issues medium, <<-CRYSTAL
          def parse(io)
            a = Bytes.new(16)
            b = Bytes.new(BUFFER_SIZE)
            size = 4096
            c = Bytes.new(size)
            io.read_fully(c)
            {a, b, c}
          end
          CRYSTAL
      end

      it "allows the size of an existing collection" do
        expect_no_issues medium, <<-CRYSTAL
          def copy(io, source)
            count = source.size
            data = Bytes.new(count)
            io.read_fully(data)
            doubled = Bytes.new(source.size * 2)
            {data, doubled}
          end
          CRYSTAL
      end

      it "allows a size capped with min or clamp" do
        expect_no_issues medium, <<-CRYSTAL
          def parse(io)
            length = io.read_bytes(UInt32)
            a = Bytes.new(Math.min(length, MAX_SIZE))
            capped = length.clamp(0, MAX_SIZE)
            b = Bytes.new(capped)
            io.read_fully(b)
            {a, b}
          end
          CRYSTAL
      end

      it "allows a size compared with a limit" do
        expect_no_issues medium, <<-CRYSTAL
          def parse(io)
            length = io.read_bytes(UInt32)
            raise "Too large" if length > MAX_SIZE
            data = Bytes.new(length)
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "allows a size compared in either order" do
        expect_no_issues medium, <<-CRYSTAL
          def parse(io)
            length = io.read_bytes(UInt32)
            return if MAX_SIZE <= length
            data = Bytes.new(length)
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "allows a size that was compared before a conversion" do
        expect_no_issues medium, <<-CRYSTAL
          def parse(io)
            length = io.read_bytes(UInt32)
            raise "Too large" if length >= 1024
            count = length.to_i
            data = Bytes.new(count)
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "allows a size checked with in?" do
        expect_no_issues medium, <<-CRYSTAL
          def parse(io)
            length = io.read_bytes(UInt32)
            return unless length.in?(1..1024)
            data = Bytes.new(length)
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "allows a size checked against a name that starts with max_" do
        expect_no_issues medium, <<-CRYSTAL
          def parse(io)
            length = io.read_bytes(UInt32)
            raise "Too large" if length > @max_length
            data = Bytes.new(length)
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "uses the configured bound names" do
        expect_no_issues custom_bounds, <<-CRYSTAL
          def parse(io)
            length = io.read_bytes(UInt32)
            raise "Too large" if other > limit_bytes
            data = Bytes.new(length)
            io.read_fully(data)
          end
          CRYSTAL

        expect_issue custom_bounds, <<-CRYSTAL, msg: msg
          def parse(io)
            length = io.read_bytes(UInt32)
            raise "Too large" if other > max_bytes
            data = Bytes.new(length)
                 # ^^^^^^^^^^^^^^^^^ error: %{msg}
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "flags a size that is only compared in another variable" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def parse(io)
            length = io.read_bytes(UInt32)
            raise "Too many" if count > 10
            data = Bytes.new(length)
                 # ^^^^^^^^^^^^^^^^^ error: %{msg}
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "allows a parameter size that is bounded" do
        expect_no_issues medium, <<-CRYSTAL
          def build(count)
            raise "Too large" if count > 100
            Slice(UInt8).new(count)
          end
          CRYSTAL
      end
    end

    describe "confidence levels" do
      it "ignores an unfilled parameter size by default" do
        expect_no_issues subject, <<-CRYSTAL
          def build(count)
            Slice(UInt8).new(count)
          end
          CRYSTAL
      end

      it "reports an unfilled parameter size as medium" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          def build(count)
            Slice(UInt8).new(count)
          # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores an array sized from a parameter" do
        expect_no_issues medium, <<-CRYSTAL
          def build(count)
            Array(Int32).new(count)
          end
          CRYSTAL
      end

      it "reports a size from a same-file read helper as medium" do
        expect_no_issues subject, <<-CRYSTAL
          def parse(io)
            length = read_header_length(io)
            Bytes.new(length)
          end

          def read_header_length(io)
            io.gets.to_s
          end
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          def parse(io)
            length = read_header_length(io)
            Bytes.new(length)
          # ^^^^^^^^^^^^^^^^^ error: %{msg}
          end

          def read_header_length(io)
            io.gets.to_s
          end
          CRYSTAL
      end

      it "allows a size from a call that is not a same-file read helper" do
        expect_no_issues medium, <<-CRYSTAL
          def parse(io)
            length = read_header_length(io)
            Bytes.new(length)
          end
          CRYSTAL
      end

      it "keeps high flags with the medium setting" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          def parse(io)
            length = io.read_bytes(UInt32)
            data = Bytes.new(length)
                 # ^^^^^^^^^^^^^^^^^ error: %{msg}
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "ignores a block parameter size" do
        expect_no_issues medium, <<-CRYSTAL
          def parse(sizes)
            sizes.each { |size| Bytes.new(size) }
          end
          CRYSTAL
      end
    end

    describe "other allocators" do
      it "flags an extra allocator" do
        expect_issue extra, <<-CRYSTAL, msg: medium_msg
          def parse(io)
            length = io.read_bytes(UInt32)
            Arena.reserve(length)
          # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores allocators with several arguments" do
        expect_no_issues medium, <<-CRYSTAL
          def parse(io)
            length = io.read_bytes(UInt32)
            Slice.new(pointer, length)
          end
          CRYSTAL
      end
    end

    describe "skipped code" do
      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/thing_spec.cr"
          def parse(io)
            length = io.read_bytes(UInt32)
            data = Bytes.new(length)
            io.read_fully(data)
          end
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro build(io)
            length = {{ io }}.read_bytes(UInt32)
            Bytes.new(length)
          end
          CRYSTAL
      end
    end
  end
end
