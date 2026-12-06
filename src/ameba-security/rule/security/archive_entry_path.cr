require "./path_checks"

module Ameba::Rule::Security
  # A rule that disallows writing files under names taken from archive entries.
  #
  # An archive entry name can hold `..` segments or an absolute path, so
  # extracting it under a target folder can write outside that folder. The
  # rule reports entry names that reach a write call in a method that does not
  # check the expanded path.
  #
  # For example, this is considered invalid:
  #
  # ```
  # reader.each_entry do |entry|
  #   File.write("#{target}/#{entry.filename}", entry.io.gets_to_end)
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
  class ArchiveEntryPath < Base
    properties do
      since_version "0.1.0"
      description "Disallows writing files under names taken from archive entries"
      sanitizers [] of String, as: Array(String)
    end

    FILE_UTILS = "FileUtils"

    MSG = "Archive entry name is used in a write path; check that the expanded path stays inside the target folder"

    WRITE_SINKS = Flow::CallPatternSet.new(%w[File.write File.open File.new Dir.mkdir Dir.mkdir_p])

    class EntryName < Flow::TaintSource
      NAME_METHODS  = %w[filename name path]
      ENTRY_READERS = %w[each_entry]
      ENTRY_LISTS   = %w[entries]
      LOOP_METHODS  = %w[each each_with_index]

      def matches?(node : Crystal::ASTNode, frame : Flow::Frame) : Bool
        return false unless node.is_a?(Crystal::Call) && node.name.in?(NAME_METHODS) && node.args.empty?

        obj = node.obj
        return false unless obj.is_a?(Crystal::Var)

        binding = frame.lookup(obj.name)
        return false unless binding && binding.kind.block_parameter?

        owner = binding.owner
        !owner.nil? && entry_owner?(owner)
      end

      private def entry_owner?(owner : Crystal::Call) : Bool
        return true if owner.name.in?(ENTRY_READERS)
        return false unless owner.name.in?(LOOP_METHODS)

        list = owner.obj
        list.is_a?(Crystal::Call) && list.name.in?(ENTRY_LISTS) && !list.obj.nil? && !list.obj.is_a?(Crystal::Path)
      end
    end

    SOURCES = [EntryName.new] of Flow::TaintSource

    @[YAML::Field(ignore: true)]
    @tracer : Flow::Tracer?

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless node.args.first(path_count(node)).any? { |path| tracer.origin(path, frame) }
      return if PathChecks.contained?(frame)

      report(source, node, MSG, Confidence::High)
    end

    private def path_count(call : Crystal::Call) : Int32
      case
      when WRITE_SINKS.matches?(call) then 1
      when file_utils?(call)          then 2
      else                                 0
      end
    end

    private def file_utils?(call : Crystal::Call) : Bool
      obj = call.obj
      obj.is_a?(Crystal::Path) && obj.names.last == FILE_UTILS
    end

    private def tracer : Flow::Tracer
      @tracer ||= PathChecks.tracer(SOURCES, sanitizers)
    end
  end
end
