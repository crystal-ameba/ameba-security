module Ameba::Security::Flow
  abstract class ProjectFiles
    EXTENSION = ".cr"

    # The source files of the project itself.
    abstract def paths : Array(String)
    abstract def read(path : String) : String?
    abstract def library_paths : Array(String)

    # All source files that a build can use, except those for specs.
    abstract def all_paths : Array(String)
  end

  class MemoryFiles < ProjectFiles
    LIBRARY_PREFIX = "lib/"
    SPEC_PREFIX    = "spec/"

    def initialize(@files : Hash(String, String))
    end

    def paths : Array(String)
      @files.keys.select(&.ends_with?(EXTENSION))
    end

    def read(path : String) : String?
      @files[path]?
    end

    def library_paths : Array(String)
      paths.select(&.starts_with?(LIBRARY_PREFIX))
    end

    def all_paths : Array(String)
      paths.reject(&.starts_with?(SPEC_PREFIX))
    end
  end

  class DiskFiles < ProjectFiles
    LIBRARY_FOLDER = "lib"

    def initialize(@root : String)
    end

    def paths : Array(String)
      collect(Path.new)
    end

    def read(path : String) : String?
      File.read(File.join(@root, path))
    rescue File::Error
      nil
    end

    # A dependency with a `path:` is a link.
    def library_paths : Array(String)
      Dir.children(File.join(@root, LIBRARY_FOLDER)).flat_map { |name| library_files(File.join(LIBRARY_FOLDER, name)) }
    rescue File::Error
      Array(String).new
    end

    def all_paths : Array(String)
      SourceTree.new(@root).paths
    end

    private def library_files(path : String) : Array(String)
      return collect(Path[path]) unless File.file?(File.join(@root, path))

      path.ends_with?(EXTENSION) ? [path] : Array(String).new
    end

    private def collect(folder : Path, found = Array(String).new) : Array(String)
      Dir.each_child(File.join(@root, folder.to_s)) do |name|
        next if name.starts_with?('.')

        relative = folder.join(name)
        info = File.info?(File.join(@root, relative.to_s), follow_symlinks: false)
        next unless info

        if info.directory?
          collect(relative, found) unless relative.to_s == LIBRARY_FOLDER
        elsif info.file? && name.ends_with?(EXTENSION)
          found << relative.to_s
        end
      end
      found
    rescue File::Error
      found
    end
  end
end
