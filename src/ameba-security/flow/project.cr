module Ameba::Security::Flow
  class Project
    LIBRARY_FOLDER     = "lib"
    SOURCE_EXTENSION   = ".cr"
    SPEC_SUFFIX        = "_spec.cr"
    SPEC_PREFIX        = "spec/"
    HIDDEN_PREFIX      = '.'
    DEFINITION_PATTERN = /\bdef\s+(?:[\w:]+\.)?([^\s(;]+)/

    # What one look into many files tells: the files of each word, the hash of each text and the files with a type like `Number`.
    private record Sources, words = WordIndex.new, texts = Hash(String, UInt64).new, type_paths = Array(String).new

    getter root : String
    @paths : Array(String)?
    @path_set : Set(String)?
    @definition_index : Hash(String, Array(String))?
    @name_paths = Hash(String, Array(String)).new
    @definitions = Hash(String, Hash(String, Int32)).new
    @declarations = Hash(String, NameDeclarations).new
    @file_declarations = Hash(String, FileDeclarations?).new
    @dependency_names : Set(String)?
    private getter sources : Sources { look_into(paths) }
    private getter other_sources : Sources { look_into(other_paths) }
    private getter own_types : Set(String) { read_own_types }
    @lock = Mutex.new(:reentrant)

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

    # True when the file holds this text. A template declares nothing, so its text changes no answer.
    def unchanged?(path : String, text : String) : Bool
      return true unless path.ends_with?(SOURCE_EXTENSION)

      @lock.synchronize { sources.texts[path]? == text.hash }
    end

    # What the project declares under the name. It is unknown when a file with the name does not parse, or when a dependency
    # or another file that no rule checks declares the name too.
    def declarations(name : String) : NameDeclarations
      @lock.synchronize { @declarations.put_if_absent(name) { join(name, declarations_with(name)) } }
    end

    # The same with another version of one file.
    def declarations(name : String, version : FileDeclarations) : NameDeclarations
      @lock.synchronize { join(name, declarations_with(name, except: version.path).try(&.<< version), version.own_types) }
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
      code = @files.read(path)
      code && Ameba::Source.new(code, path).ast
    rescue
      nil
    end

    # The files that no rule checks although a checked file may use their types. Nothing but a spec uses a spec.
    private def other_paths : Array(String)
      unchecked = (@files.paths - paths).reject { |path| path.starts_with?(SPEC_PREFIX) || path.ends_with?(SPEC_SUFFIX) }
      @files.library_paths + @files.linked_paths + unchecked
    end

    private def look_into(paths : Array(String)) : Sources
      sources = Sources.new
      paths.each do |path|
        code = @files.read(path) || next
        sources.words.add(path, code)
        sources.texts[path] = code.hash
        sources.type_paths << path if code.scrub.matches?(FileDeclarations::SCALAR_TYPE)
      end
      sources
    end

    private def read_own_types : Set(String)
      paths = sources.type_paths + other_sources.type_paths
      paths.flat_map { |path| declarations_in(path).try(&.own_types.to_a) || RequestTypes::SCALARS }.to_set
    end

    private def join(name : String, files : Array(FileDeclarations)?, types = Set(String).new) : NameDeclarations
      return NameDeclarations.unknown if files.nil? || files.none?(&.declares?(name)) || files.any?(&.in_macro?(name))

      in_other_source?(name) ? NameDeclarations.unknown : NameDeclarations.new(name, files, own_types + types)
    end

    # A file that does not parse may declare it.
    private def in_other_source?(name : String) : Bool
      other_sources.words.paths(word(name)).any? do |path|
        file = declarations_in(path)
        file.nil? || file.declares?(name) || file.in_macro?(name)
      end
    end

    # Nil when a file that mentions the name does not parse.
    private def declarations_with(name : String, except path : String? = nil) : Array(FileDeclarations)?
      files = sources.words.paths(word(name)).reject(path).map { |candidate| declarations_in(candidate) }
      files.compact if files.none?(Nil)
    end

    private def word(name : String) : String
      name.sub(MethodNames::MARK_SUFFIX, "")
    end

    private def declarations_in(path : String) : FileDeclarations?
      @file_declarations.put_if_absent(path) { parse(path).try { |tree| FileDeclarations.new(tree, path) } }
    end

    private def library_names : Set(String)
      names = Set(String).new
      @files.library_paths.each do |path|
        names.concat(DefNames.in(@files.read(path) || next))
      rescue ArgumentError
        next
      end
      names
    end
  end
end
