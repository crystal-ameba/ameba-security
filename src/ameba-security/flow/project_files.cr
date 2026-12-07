module Ameba::Security::Flow
  abstract class ProjectFiles
    abstract def paths : Array(String)
    abstract def read(path : String) : String?
    abstract def each_library_text(& : String ->) : Nil
  end

  class MemoryFiles < ProjectFiles
    LIBRARY_PREFIX = "lib/"

    def initialize(@files : Hash(String, String))
    end

    def paths : Array(String)
      @files.keys
    end

    def read(path : String) : String?
      @files[path]?
    end

    def each_library_text(& : String ->) : Nil
      @files.each { |path, text| yield text if path.starts_with?(LIBRARY_PREFIX) }
    end
  end

  class DiskFiles < ProjectFiles
    LIBRARY_FOLDER = "lib"
    EXTENSION      = ".cr"

    def initialize(@root : String)
    end

    def paths : Array(String)
      found = Array(String).new
      collect(Path.new, found)
      found
    end

    def read(path : String) : String?
      File.read(File.join(@root, path))
    rescue File::Error
      nil
    end

    def each_library_text(& : String ->) : Nil
      Dir.glob(File.join(@root, LIBRARY_FOLDER, "**", "*#{EXTENSION}")) do |path|
        text = begin
          File.read(path)
        rescue File::Error
          next
        end
        yield text
      end
    end

    private def collect(folder : Path, found : Array(String)) : Nil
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
    rescue File::Error
      nil
    end
  end
end
