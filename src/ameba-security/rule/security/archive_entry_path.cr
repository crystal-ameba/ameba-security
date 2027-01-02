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

      def self.of(type : Crystal::ASTNode?, scope : AST::Scope) : Reader?
        values.find { |reader| Flow.constant_named?(type, reader.type_name, scope) }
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

      def matches?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
        return false unless node.is_a?(Crystal::Call) && node.args.empty?

        var = node.obj
        return false unless var.is_a?(Crystal::Var)

        found = entry_reader(var, scope)
        return false unless found

        reader = found.reader
        return false if @visible && reader.nil?

        node.name.in?(reader ? [reader.name_method] : UNKNOWN_NAMES)
      end

      private def entry_reader(var : Crystal::Var, scope : AST::Scope) : Origin?
        variable = scope.find_variable(var.name)
        return unless variable

        case variable.kind
        in .block_parameter? then loop_reader(variable)
        in .local?           then next_entry_reader(variable)
        in .parameter?       then nil
        end
      end

      private def loop_reader(variable : AST::Variable) : Origin?
        owner = variable.owner
        return unless owner

        outer = variable.scope.parent || variable.scope
        return Origin.new(receiver_reader(owner.obj, outer, Reader::ZipReader, Reader::TarReader)) if owner.name == ENTRY_LOOP

        list = owner.obj
        return unless list.is_a?(Crystal::Call) && list.name == ENTRY_LIST

        receiver = list.obj
        return if receiver.nil? || receiver.is_a?(Crystal::Path)

        Origin.new(receiver_reader(receiver, outer, Reader::ZipFile))
      end

      private def next_entry_reader(variable : AST::Variable) : Origin?
        assignments = variable.assignments
        return if assignments.empty?

        calls = assignments.map { |assignment| unwrapped(assignment.value) }
        return unless calls.all? { |call| call.is_a?(Crystal::Call) && call.name == ENTRY_NEXT && !call.obj.nil? }

        first = assignments.first
        Origin.new(receiver_reader(unwrapped(first.value).as(Crystal::Call).obj, first.scope, Reader::ZipReader, Reader::TarReader))
      end

      private def unwrapped(node : Crystal::ASTNode) : Crystal::ASTNode
        node.is_a?(Crystal::Call) && node.name.in?(UNWRAPPED) && node.obj ? node.obj.as(Crystal::ASTNode) : node
      end

      private def receiver_reader(receiver : Crystal::ASTNode?, scope : AST::Scope, *allowed : Reader) : Reader?
        return unless receiver

        reader = ReaderOrigin.of(receiver, scope)
        reader if reader && reader.in?(allowed)
      end
    end

    module ReaderOrigin
      extend self

      MAX_DEPTH = 4

      def of(node : Crystal::ASTNode, scope : AST::Scope, depth : Int32 = 0) : Reader?
        return if depth > MAX_DEPTH

        case node
        when Crystal::Var
          variable_reader(node, scope, depth)
        when Crystal::Call
          creation(node, scope) || (node.name == EntryName::UNWRAPPED.first && node.obj ? of(node.obj.as(Crystal::ASTNode), scope, depth + 1) : nil)
        end
      end

      private def variable_reader(var : Crystal::Var, scope : AST::Scope, depth : Int32) : Reader?
        variable = scope.find_variable(var.name)
        return unless variable

        case variable.kind
        in .parameter?       then parameter_reader(variable, var.name)
        in .block_parameter? then variable.owner.try { |owner| creation(owner, variable.scope.parent || variable.scope) }
        in .local?           then local_reader(variable, depth)
        end
      end

      private def local_reader(variable : AST::Variable, depth : Int32) : Reader?
        readers = variable.assignments.map { |assignment| of(assignment.value, assignment.scope, depth + 1) }
        readers.first? if !readers.empty? && readers.uniq.size == 1
      end

      private def parameter_reader(variable : AST::Variable, name : String) : Reader?
        owner = variable.scope.node
        return unless owner.is_a?(Crystal::Def)

        restriction = owner.args.find { |argument| argument.name == name }.try(&.restriction)
        restriction_reader(restriction, variable.scope)
      end

      private def restriction_reader(type : Crystal::ASTNode?, scope : AST::Scope) : Reader?
        case type
        when Crystal::Path  then Reader.of(type, scope)
        when Crystal::Union then type.types.compact_map { |member| restriction_reader(member, scope) }.first?
        end
      end

      private def creation(call : Crystal::Call, scope : AST::Scope) : Reader?
        return unless call.name.in?(EntryName::CREATORS)

        Reader.of(call.obj, scope)
      end
    end

    SOURCES     = [EntryName.new(visible: true)] of Flow::TaintSource
    ANY_SOURCES = [EntryName.new(visible: false)] of Flow::TaintSource

    private record Tracers, visible : Flow::Tracer, any : Flow::Tracer

    @[YAML::Field(ignore: true)]
    private getter file_tracers : Tracers { tracers(base_names: true) }

    @[YAML::Field(ignore: true)]
    private getter folder_tracers : Tracers { tracers(base_names: false) }

    def test(source, node : Crystal::Call, scope : AST::Scope)
      entry = Support::FileCalls.find_variable(node, scope)
      return unless entry && (entry.kind.write? || entry.kind.move?)

      tracers = entry.on_directory? ? folder_tracers : file_tracers
      found = entry.paths(node).compact_map { |path| confidence(tracers, path, node, scope) }.max?
      return unless found

      report(source, node, found.high? ? MSG : MSG_MAY, found)
    end

    private def confidence(tracers : Tracers, path : Crystal::ASTNode, call : Crystal::Call, scope : AST::Scope) : Confidence?
      level = [
        traced_confidence(tracers.visible, path, scope, Confidence::High),
        traced_confidence(tracers.any, path, scope, Confidence::Medium),
      ].compact.max?
      return unless level

      case Support::PathChecks.guard(tracers.any, path, call, scope)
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
