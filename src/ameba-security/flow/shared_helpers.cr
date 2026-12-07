module Ameba::Security::Flow
  class SharedHelpers
    private record Built, table : HelperTable, names : MethodNames

    getter project : Project
    @@creation = Mutex.new

    @built : Built?
    @lock = Mutex.new

    def self.guarded(& : -> SharedHelpers) : SharedHelpers
      @@creation.synchronize { yield }
    end

    def initialize(@project : Project, @sanitizers : CallPatternSet, @options : HelperOptions = HelperOptions.new, &@sink : HelperIndex::Sink)
      @scanned = Set(String).new
    end

    def table : HelperTable
      built.table
    end

    def mentions_dangerous?(text : String) : Bool
      built.names.mentioned_in?(text)
    end

    private def built : Built
      @lock.synchronize { @built ||= build }
    end

    private def build : Built
      drafts = scan(hinted_paths, true)
      (HelperPropagation::FIRST_FORWARDED_DEPTH..HelperIndex::MAX_HOPS).each do |depth|
        drafts.concat(scan(mentioning(drafts), false))
        HelperPropagation.new(HelperScope.new(project, HelperTable.empty, table_of(drafts)), @sanitizers).round(drafts, depth)
      end
      drafts.concat(scan(mentioning(drafts), false))
      methods = drafts.map(&.method)
      Built.new(HelperTable.new(methods), MethodNames.of(methods))
    end

    private def table_of(drafts : Array(HelperDraft)) : HelperTable
      HelperTable.new(drafts.map(&.method))
    end

    private def hinted_paths : Array(String)
      project.paths.select { |path| project.text(path).try { |code| @options.hint_matches?(code) } }
    end

    private def mentioning(drafts : Array(HelperDraft)) : Array(String)
      names = MethodNames.of(drafts.map(&.method))
      return Array(String).new if names.empty?

      project.paths.select { |path| !@scanned.includes?(path) && project.text(path).try { |code| names.mentioned_in?(code) } }
    end

    private def scan(paths : Array(String), detect : Bool) : Array(HelperDraft)
      paths.flat_map { |path| scan_file(path, detect) }
    end

    private def scan_file(path : String, detect : Bool) : Array(HelperDraft)
      return Array(HelperDraft).new if @options.excluded?(path) || !@scanned.add?(path)

      ast = project.ast(path)
      ast ? HelperScan.new(ast, path, @sanitizers, @options, detect && @options.candidate_in?(ast), &@sink).drafts : Array(HelperDraft).new
    end
  end
end
