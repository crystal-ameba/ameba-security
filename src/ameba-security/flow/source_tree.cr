module Ameba::Security::Flow
  # The source files below a root, also in hidden folders and behind links. A folder is read once, because a link may lead back.
  # A folder that cannot be read counts as a file, so that a reader finds out.
  class SourceTree
    EXTENSION   = ".cr"
    GIT_FOLDER  = ".git"
    SPEC_FOLDER = "spec"

    getter paths = Array(String).new
    @links = [Path.new]
    @folders = Set(String).new

    def initialize(@root : String)
      while link = @links.shift?
        follow(link)
      end
    end

    private def follow(link : Path) : Nil
      target = File.realpath(File.join(@root, link.to_s))
      add_folder(link, target) if File.directory?(target)
      add_file(link) if File.file?(target)
    rescue File::NotFoundError
      nil
    rescue File::Error
      paths << link.to_s
    end

    private def add_folder(folder : Path, target : String) : Nil
      return unless @folders.add?(target)

      Dir.each_child(target) do |name|
        path = folder.join(name)
        add(path, File.join(target, name)) unless name == GIT_FOLDER || path.to_s == SPEC_FOLDER
      end
    rescue File::Error
      paths << folder.to_s
    end

    private def add(path : Path, target : String) : Nil
      info = File.info?(target, follow_symlinks: false) || return

      case
      when info.symlink?   then @links << path
      when info.directory? then add_folder(path, target)
      when info.file?      then add_file(path)
      end
    end

    private def add_file(path : Path) : Nil
      paths << path.to_s if path.extension == EXTENSION
    end
  end
end
