module Ameba::Security::Flow
  class Project
    LIBRARY_FOLDER     = "lib"
    SOURCE_EXTENSION   = ".cr"
    SPEC_SUFFIX        = "_spec.cr"
    HIDDEN_PREFIX      = '.'
    DEFINITION_PATTERN = /\bdef\s+(?:[\w:]+\.)?([^\s(;]+)/

    @@projects = Hash(String, Project).new
    @@lock = Mutex.new

    getter root : String
    @paths : Array(String)?
    @path_set : Set(String)?
    @definition_index : Hash(String, Array(String))?
    @name_paths = Hash(String, Array(String)).new
    @definitions = Hash(String, Hash(String, Int32)).new
    @dependency_names : Set(String)?
    @lock = Mutex.new(:reentrant)

    def self.at(root : String = Dir.current) : Project
      @@lock.synchronize { @@projects[root] ||= new(root, DiskFiles.new(root)) }
    end

    def self.register(root : String, project : Project) : Project
      @@lock.synchronize { @@projects[root] = project }
    end

    def self.new(root : String, files : Hash(String, String)) : Project
      new(root, MemoryFiles.new(files))
    end

    def initialize(@root : String, @files : ProjectFiles)
    end

    def paths : Array(String)
      @lock.synchronize { @paths ||= production_paths }
    end

    def text(path : String) : String?
      return unless known?(path)

      @files.read(path)
    end

    def ast(path : String) : Crystal::ASTNode?
      return unless known?(path)

      parse(path)
    end

    def definition_count(name : String, except path : String? = nil) : Int32
      definition_paths(name).sum { |candidate| candidate == path ? 0 : definitions_in(candidate).fetch(name, 0) }
    end

    def dependency_name?(name : String) : Bool
      @lock.synchronize { @dependency_names ||= library_names }.includes?(name)
    end

    private def production_paths : Array(String)
      @files.paths.select { |path| production?(path) }.sort!
    end

    private def production?(path : String) : Bool
      parts = Path[path].parts
      return false if parts.first? == LIBRARY_FOLDER || parts.any?(&.starts_with?(HIDDEN_PREFIX))

      path.ends_with?(SOURCE_EXTENSION) && !path.ends_with?(SPEC_SUFFIX) && ProductionPath.production?(parts[0...-1])
    end

    private def known?(path : String) : Bool
      @lock.synchronize { (@path_set ||= paths.to_set).includes?(path) }
    end

    private def definition_paths(name : String) : Array(String)
      @lock.synchronize do
        @name_paths.fetch(name) do
          @name_paths[name] = definition_index.compact_map { |token, token_paths| token_paths if token.starts_with?(name) }.flatten.uniq!
        end
      end
    end

    private def definition_index : Hash(String, Array(String))
      @definition_index ||= begin
        index = Hash(String, Array(String)).new
        paths.each do |path|
          code = text(path) || next
          defined_names(code).each { |token| (index[token] ||= Array(String).new) << path }
        end
        index
      end
    end

    private def defined_names(code : String) : Array(String)
      code.scan(DEFINITION_PATTERN).map(&.[1]).uniq!
    rescue ArgumentError
      Array(String).new
    end

    private def definitions_in(path : String) : Hash(String, Int32)
      @lock.synchronize do
        @definitions.fetch(path) do
          tree = ast(path)
          @definitions[path] = tree ? DefinitionCounter.of(tree) : Hash(String, Int32).new
        end
      end
    end

    private def parse(path : String) : Crystal::ASTNode?
      code = text(path)
      code && Ameba::Source.new(code, path).ast
    rescue
      nil
    end

    private def library_names : Set(String)
      names = Set(String).new
      @files.each_library_text do |text|
        DefNames.in(text).each { |name| names << name }
      rescue ArgumentError
        next
      end
      names
    end
  end
end
