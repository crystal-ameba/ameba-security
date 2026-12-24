module Ameba::Security::Flow
  abstract class ProjectFiles
    abstract def paths : Array(String)
    abstract def read(path : String) : String?
    abstract def library_paths : Array(String)

    # The files behind the links in the source folders.
    def linked_paths : Array(String)
      Array(String).new
    end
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

    def library_paths : Array(String)
      @files.keys.select(&.starts_with?(LIBRARY_PREFIX))
    end
  end

  class DiskFiles < ProjectFiles
    LIBRARY_FOLDER = "lib"
    EXTENSION      = ".cr"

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
      Dir.children(File.join(@root, LIBRARY_FOLDER)).flat_map { |name| collect(Path[LIBRARY_FOLDER, name]) }
    rescue File::Error
      Array(String).new
    end

    def linked_paths : Array(String)
      links = Array(Path).new
      collect(Path.new, links: links)
      links.flat_map { |link| files_behind(link) }.select(&.ends_with?(EXTENSION))
    end

    private def files_behind(link : Path) : Array(String)
      File.file?(File.join(@root, link.to_s)) ? [link.to_s] : collect(link)
    rescue File::Error
      Array(String).new
    end

    # The links below the folder are not followed, they may lead back.
    private def collect(folder : Path, found = Array(String).new, links = Array(Path).new) : Array(String)
      Dir.each_child(File.join(@root, folder.to_s)) do |name|
        next if name.starts_with?('.')

        relative = folder.join(name)
        info = File.info?(File.join(@root, relative.to_s), follow_symlinks: false)
        next unless info

        case
        when info.symlink?                            then links << relative
        when info.directory?                          then collect(relative, found, links) unless relative.to_s == LIBRARY_FOLDER
        when info.file? && name.ends_with?(EXTENSION) then found << relative.to_s
        end
      end
      found
    rescue File::Error
      found
    end
  end
end
