require "../../support/file_calls"
require "../../support/path_checks"

module Ameba::Rule::Security
  # A rule that disallows writing files under names taken from archive entries.
  #
  # An entry name can hold `..` segments or an absolute path, so extracting it
  # under a target folder can write outside that folder.
  #
  # - High: the name reaches a write, copy, move or link call without a check
  #   of the expanded path, and the reader is created in the method or is a
  #   typed parameter.
  # - Medium: the entries come from a value of unknown type, or the name went
  #   through a method the rule cannot see into.
  #
  # A base name is accepted only for a call that acts on one file. The readers
  # are `Compress::Zip::Reader`, `Compress::Zip::File` and the tar reader of
  # Crystar.
  #
  # The rule is disabled by default, see Accuracy in the README.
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
  # root = File.expand_path(target).rchop('/')
  # reader.each_entry do |entry|
  #   path = File.expand_path(entry.filename, root)
  #   raise "invalid entry" unless path.starts_with?(root + File::SEPARATOR)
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
  #   ExtraSanitizers: []
  # ```
  #
  # Reference: [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
  class ArchiveEntryPath < Base
    properties do
      since_version "0.1.0"
      description "Disallows writing files under names taken from archive entries"
      min_confidence :high, as: Confidence
      enabled false
      extra_sanitizers [] of String, as: Array(String)
    end

    MSG     = "Archive entry name is used in a write path; check that the expanded path stays inside the target folder"
    MSG_MAY = "Archive entry name may be used in a write path; check that the expanded path stays inside the target folder"

    enum Reader
      ZipReader
      ZipFile
      TarReader

      def self.of(type : Crystal::ASTNode?, frame : AST::Scope) : Reader?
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

      def matches?(node : Crystal::ASTNode, frame : AST::Scope) : Bool
        return false unless node.is_a?(Crystal::Call) && node.args.empty?

        variable = node.obj
        return false unless variable.is_a?(Crystal::Var)

        found = entry_reader(variable, frame)
        return false unless found

        reader = found.reader
        return false if @visible && reader.nil?

        node.name.in?(reader ? [reader.name_method] : UNKNOWN_NAMES)
      end

      private def entry_reader(variable : Crystal::Var, frame : AST::Scope) : Origin?
        binding = frame.find_variable(variable.name)
        return unless binding

        case binding.kind
        in .block_parameter? then loop_reader(binding)
        in .local?           then next_entry_reader(binding)
        in .parameter?       then nil
        end
      end

      private def loop_reader(binding : AST::Variable) : Origin?
        owner = binding.owner
        return unless owner

        outer = binding.scope.parent || binding.scope
        return Origin.new(receiver_reader(owner.obj, outer, Reader::ZipReader, Reader::TarReader)) if owner.name == ENTRY_LOOP

        list = owner.obj
        return unless list.is_a?(Crystal::Call) && list.name == ENTRY_LIST

        receiver = list.obj
        return if receiver.nil? || receiver.is_a?(Crystal::Path)

        Origin.new(receiver_reader(receiver, outer, Reader::ZipFile))
      end

      private def next_entry_reader(binding : AST::Variable) : Origin?
        assignments = binding.assignments
        return if assignments.empty?

        calls = assignments.map { |assignment| unwrapped(assignment.value) }
        return unless calls.all? { |call| call.is_a?(Crystal::Call) && call.name == ENTRY_NEXT && !call.obj.nil? }

        first = assignments.first
        Origin.new(receiver_reader(unwrapped(first.value).as(Crystal::Call).obj, first.scope, Reader::ZipReader, Reader::TarReader))
      end

      private def unwrapped(node : Crystal::ASTNode) : Crystal::ASTNode
        node.is_a?(Crystal::Call) && node.name.in?(UNWRAPPED) && node.obj ? node.obj.as(Crystal::ASTNode) : node
      end

      private def receiver_reader(receiver : Crystal::ASTNode?, frame : AST::Scope, *allowed : Reader) : Reader?
        return unless receiver

        reader = ReaderOrigin.of(receiver, frame)
        reader if reader && reader.in?(allowed)
      end
    end

    module ReaderOrigin
      extend self

      MAX_DEPTH = 4

      def of(node : Crystal::ASTNode, frame : AST::Scope, depth : Int32 = 0) : Reader?
        return if depth > MAX_DEPTH

        case node
        when Crystal::Var
          variable_reader(node, frame, depth)
        when Crystal::Call
          creation(node, frame) || (node.name == EntryName::UNWRAPPED.first && node.obj ? of(node.obj.as(Crystal::ASTNode), frame, depth + 1) : nil)
        end
      end

      private def variable_reader(variable : Crystal::Var, frame : AST::Scope, depth : Int32) : Reader?
        binding = frame.find_variable(variable.name)
        return unless binding

        case binding.kind
        in .parameter?       then parameter_reader(binding, variable.name)
        in .block_parameter? then binding.owner.try { |owner| creation(owner, binding.scope.parent || binding.scope) }
        in .local?           then local_reader(binding, depth)
        end
      end

      private def local_reader(binding : AST::Variable, depth : Int32) : Reader?
        readers = binding.assignments.map { |assignment| of(assignment.value, assignment.scope, depth + 1) }
        readers.first? if !readers.empty? && readers.uniq.size == 1
      end

      private def parameter_reader(binding : AST::Variable, name : String) : Reader?
        owner = binding.scope.node
        return unless owner.is_a?(Crystal::Def)

        restriction = owner.args.find { |argument| argument.name == name }.try(&.restriction)
        restriction_reader(restriction, binding.scope)
      end

      private def restriction_reader(type : Crystal::ASTNode?, frame : AST::Scope) : Reader?
        case type
        when Crystal::Path  then Reader.of(type, frame)
        when Crystal::Union then type.types.compact_map { |member| restriction_reader(member, frame) }.first?
        end
      end

      private def creation(call : Crystal::Call, frame : AST::Scope) : Reader?
        return unless call.name.in?(EntryName::CREATORS)

        Reader.of(call.obj, frame)
      end
    end

    SOURCES     = [EntryName.new(visible: true)] of Flow::TaintSource
    ANY_SOURCES = [EntryName.new(visible: false)] of Flow::TaintSource

    private record Tracers, visible : Flow::Tracer, any : Flow::Tracer

    @[YAML::Field(ignore: true)]
    private getter file_tracers : Tracers { tracers(base_names: true) }

    @[YAML::Field(ignore: true)]
    private getter folder_tracers : Tracers { tracers(base_names: false) }

    def test(source, node : Crystal::Call, frame : AST::Scope)
      entry = Support::FileCalls.find_variable(node, frame)
      return unless entry && (entry.kind.write? || entry.kind.move?)

      tracers = entry.on_directory? ? folder_tracers : file_tracers
      found = entry.paths(node).compact_map { |path| confidence(tracers, path, node, frame) }.max?
      return unless found

      report(source, node, found.high? ? MSG : MSG_MAY, found)
    end

    private def confidence(tracers : Tracers, path : Crystal::ASTNode, call : Crystal::Call, frame : AST::Scope) : Confidence?
      level = [
        traced_confidence(tracers.visible, path, frame, Confidence::High),
        traced_confidence(tracers.any, path, frame, Confidence::Medium),
      ].compact.max?
      return unless level

      case Support::PathChecks.guard(tracers.any, path, call, frame)
      in .rooted?  then nil
      in .checked? then level.lower
      in .none?    then level
      end
    end

    private def tracers(base_names : Bool) : Tracers
      Tracers.new(Support::PathChecks.tracer(SOURCES, extra_sanitizers, base_names), Support::PathChecks.tracer(ANY_SOURCES, extra_sanitizers, base_names))
    end
  end
end
