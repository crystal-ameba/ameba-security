require "./file_calls"
require "./path_checks"

module Ameba::Rule::Security
  # A rule that disallows writing files under names taken from archive entries.
  #
  # An archive entry name can hold `..` segments or an absolute path, so
  # extracting it under a target folder can write outside that folder. With
  # default settings the rule reports an entry name that reaches a write, copy,
  # move or link call when the name comes from a reader the method creates or
  # receives as a typed parameter and the expanded path is not checked before
  # the call. An entry loop on a value of unknown type is reported with medium
  # confidence, and so is a name that only passed through a method the rule
  # cannot see into. The entries are the ones of `Compress::Zip::Reader`
  # (`each_entry`, `next_entry`), `Compress::Zip::File#entries` and the tar
  # reader of Crystar; the name is `filename` for zip and `name` for tar.
  # A base name is accepted for a call that acts on one file. It is not for a
  # call that also acts on folders, such as `FileUtils.cp_r`: the base name of
  # an entry can be `..`.
  #
  # For example, this is considered invalid:
  #
  # ```
  # Compress::Zip::Reader.open("input.zip") do |reader|
  #   reader.each_entry do |entry|
  #     File.write("#{target}/#{entry.filename}", entry.io.gets_to_end)
  #   end
  # end
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # reader.each_entry do |entry|
  #   path = File.expand_path(entry.filename, target)
  #   raise "invalid entry" unless path.starts_with?(target + File::SEPARATOR)
  #   File.write(path, entry.io.gets_to_end)
  # end
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/ArchiveEntryPath:
  #   Enabled: true
  #   MinConfidence: High
  #   Sanitizers: []
  # ```
  #
  # Reference: [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
  #
  # Docs: [Compress::Zip::Reader](https://crystal-lang.org/api/latest/Compress/Zip/Reader.html), [Compress::Zip::File](https://crystal-lang.org/api/latest/Compress/Zip/File.html), [File](https://crystal-lang.org/api/latest/File.html), [Crystar](https://github.com/naqvis/crystar)
  class ArchiveEntryPath < Base
    properties do
      since_version "0.1.0"
      description "Disallows writing files under names taken from archive entries"
      sanitizers [] of String, as: Array(String)
    end

    MSG     = "Archive entry name is used in a write path; check that the expanded path stays inside the target folder"
    MAY_MSG = "Archive entry name may be used in a write path; check that the expanded path stays inside the target folder"

    enum Reader
      ZipReader
      ZipFile
      TarReader

      def self.of(type : Crystal::ASTNode?, frame : Flow::Frame) : Reader?
        values.find { |reader| Flow.constant_named?(type, reader.type_name, frame) }
      end

      def type_name : String
        case self
        in .zip_reader? then "Compress::Zip::Reader"
        in .zip_file?   then "Compress::Zip::File"
        in .tar_reader? then "Crystar::Reader"
        end
      end

      def name_method : String
        tar_reader? ? "name" : "filename"
      end
    end

    class EntryName < Flow::TaintSource
      UNKNOWN_NAMES = %w[filename name]
      CREATORS      = %w[new open]
      ENTRY_LOOP    = "each_entry"
      ENTRY_NEXT    = "next_entry"
      ENTRY_LIST    = "entries"
      UNWRAPPED     = %w[not_nil!]

      record Origin, reader : Reader?

      def initialize(@visible : Bool)
      end

      def matches?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
        return false unless node.is_a?(Crystal::Call) && node.args.empty?

        variable = node.obj
        return false unless variable.is_a?(Crystal::Var)

        found = entry_reader(variable, frame)
        return false unless found

        reader = found.reader
        return false if @visible && reader.nil?

        node.name.in?(reader ? [reader.name_method] : UNKNOWN_NAMES)
      end

      private def entry_reader(variable : Crystal::Var, frame : Flow::Frame) : Origin?
        binding = frame.lookup(variable.name)
        return unless binding

        case binding.kind
        in .block_parameter? then loop_reader(binding)
        in .local?           then next_entry_reader(binding)
        in .parameter?       then nil
        end
      end

      private def loop_reader(binding : Flow::Binding) : Origin?
        owner = binding.owner
        return unless owner

        outer = binding.frame.parent || binding.frame
        return Origin.new(receiver_reader(owner.obj, outer, Reader::ZipReader, Reader::TarReader)) if owner.name == ENTRY_LOOP

        list = owner.obj
        return unless list.is_a?(Crystal::Call) && list.name == ENTRY_LIST

        receiver = list.obj
        return if receiver.nil? || receiver.is_a?(Crystal::Path)

        Origin.new(receiver_reader(receiver, outer, Reader::ZipFile))
      end

      private def next_entry_reader(binding : Flow::Binding) : Origin?
        assignments = binding.assignments
        return if assignments.empty?

        calls = assignments.map { |assignment| unwrapped(assignment.value) }
        return unless calls.all? { |call| call.is_a?(Crystal::Call) && call.name == ENTRY_NEXT && !call.obj.nil? }

        first = assignments.first
        Origin.new(receiver_reader(unwrapped(first.value).as(Crystal::Call).obj, first.frame, Reader::ZipReader, Reader::TarReader))
      end

      private def unwrapped(node : Crystal::ASTNode) : Crystal::ASTNode
        node.is_a?(Crystal::Call) && node.name.in?(UNWRAPPED) && node.obj ? node.obj.as(Crystal::ASTNode) : node
      end

      private def receiver_reader(receiver : Crystal::ASTNode?, frame : Flow::Frame, *allowed : Reader) : Reader?
        return unless receiver

        reader = ReaderOrigin.of(receiver, frame)
        reader if reader && reader.in?(allowed)
      end
    end

    module ReaderOrigin
      extend self

      MAX_DEPTH = 4

      def of(node : Crystal::ASTNode, frame : Flow::Frame, depth : Int32 = 0) : Reader?
        return if depth > MAX_DEPTH

        case node
        when Crystal::Var
          variable_reader(node, frame, depth)
        when Crystal::Call
          creation(node, frame) || (node.name == EntryName::UNWRAPPED.first && node.obj ? of(node.obj.as(Crystal::ASTNode), frame, depth + 1) : nil)
        end
      end

      private def variable_reader(variable : Crystal::Var, frame : Flow::Frame, depth : Int32) : Reader?
        binding = frame.lookup(variable.name)
        return unless binding

        case binding.kind
        in .parameter?       then parameter_reader(binding, variable.name)
        in .block_parameter? then binding.owner.try { |owner| creation(owner, binding.frame.parent || binding.frame) }
        in .local?           then local_reader(binding, depth)
        end
      end

      private def local_reader(binding : Flow::Binding, depth : Int32) : Reader?
        readers = binding.assignments.map { |assignment| of(assignment.value, assignment.frame, depth + 1) }
        readers.first? if !readers.empty? && readers.uniq.size == 1
      end

      private def parameter_reader(binding : Flow::Binding, name : String) : Reader?
        owner = binding.frame.node
        return unless owner.is_a?(Crystal::Def)

        restriction = owner.args.find { |argument| argument.name == name }.try(&.restriction)
        restriction_reader(restriction, binding.frame)
      end

      private def restriction_reader(type : Crystal::ASTNode?, frame : Flow::Frame) : Reader?
        case type
        when Crystal::Path  then Reader.of(type, frame)
        when Crystal::Union then type.types.compact_map { |member| restriction_reader(member, frame) }.first?
        end
      end

      private def creation(call : Crystal::Call, frame : Flow::Frame) : Reader?
        return unless call.name.in?(EntryName::CREATORS)

        Reader.of(call.obj, frame)
      end
    end

    SOURCES     = [EntryName.new(visible: true)] of Flow::TaintSource
    ANY_SOURCES = [EntryName.new(visible: false)] of Flow::TaintSource

    private record Tracers, visible : Flow::Tracer, any : Flow::Tracer

    @[YAML::Field(ignore: true)]
    @file_tracers : Tracers?

    @[YAML::Field(ignore: true)]
    @folder_tracers : Tracers?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      entry = FileCalls.lookup(node, frame)
      return unless entry && (entry.kind.write? || entry.kind.move?)

      tracers = entry.on_directory? ? folder_tracers : file_tracers
      found = entry.paths(node).compact_map { |path| confidence(tracers, path, node, frame) }.max?
      return unless found

      report(source, node, found.high? ? MSG : MAY_MSG, found)
    end

    private def confidence(tracers : Tracers, path : Crystal::ASTNode, call : Crystal::Call, frame : Flow::Frame) : Confidence?
      level = [
        traced_confidence(tracers.visible, path, frame, Confidence::High),
        traced_confidence(tracers.any, path, frame, Confidence::Medium),
      ].compact.max?
      return unless level

      case PathChecks.guard(tracers.any, path, call, frame)
      in .rooted?  then nil
      in .checked? then level.lower
      in .none?    then level
      end
    end

    private def file_tracers : Tracers
      @file_tracers ||= tracers(base_names: true)
    end

    private def folder_tracers : Tracers
      @folder_tracers ||= tracers(base_names: false)
    end

    private def tracers(base_names : Bool) : Tracers
      Tracers.new(PathChecks.tracer(SOURCES, sanitizers, base_names), PathChecks.tracer(ANY_SOURCES, sanitizers, base_names))
    end
  end
end
