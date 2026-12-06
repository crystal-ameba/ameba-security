module Ameba::Rule::Security::FileCalls
  alias Flow = Ameba::Security::Flow

  enum Kind
    Read
    Write
    Delete
    Move
    List
    Test
  end

  record Param, position : Int32?, names : Array(String), destination : Bool = false, rest : Bool = false

  record Entry, type : String, method : String, kind : Kind, params : Array(Param), on_directory : Bool = false, moded : Bool = false do
    def name : String
      "#{type}.#{method}"
    end

    def on_directory? : Bool
      on_directory
    end

    def paths(call : Crystal::Call) : Array(Crystal::ASTNode)
      params.flat_map { |param| FileCalls.arguments(call, param) }
    end

    def destinations(call : Crystal::Call) : Array(Crystal::ASTNode)
      kind.write? ? paths(call) : params.select(&.destination).flat_map { |param| FileCalls.arguments(call, param) }
    end
  end

  WRITE_MODE    = /[wa+]/
  MODE_ARGUMENT = "mode"
  MODE_POSITION = 1

  ENTRIES = [
    entries("File", Kind::Read, %w[read each_line read_lines], path(0, "filename")),
    entries("File", Kind::Read, %w[open new], path(0, "filename"), moded: true),
    entries("File", Kind::Write, %w[write], path(0, "filename", destination: true)),
    entries("File", Kind::Write, %w[touch], path(0, "filename", destination: true), on_directory: true),
    entries("File", Kind::Write, %w[chmod chown], path(0, "path", destination: true), on_directory: true),
    entries("File", Kind::Write, %w[utime], path(2, "filename", destination: true), on_directory: true),
    entries("File", Kind::Delete, %w[delete delete?], path(0, "path")),
    entries("File", Kind::Move, %w[rename], path(0, "old_filename"), path(1, "new_filename", destination: true), on_directory: true),
    entries("File", Kind::Move, %w[copy], path(0, "src"), path(1, "dst", destination: true)),
    entries("File", Kind::Move, %w[link symlink], path(0, "old_path"), path(1, "new_path", destination: true)),
    entries("File", Kind::Test, %w[info info? exists? empty? readable? writable? executable? file? directory? symlink? readlink readlink? realpath real_path], path(0, "path")),
    entries("File", Kind::Test, %w[size], path(0, "filename")),
    entries("File", Kind::Test, %w[same?], path(0, "path1"), path(1, "path2")),
    entries("File", Kind::Test, %w[same_content?], path(0, "path1"), path(1, "path2")),
    entries("File", Kind::Test, %w[tempname], named("dir")),
    entries("File", Kind::Write, %w[tempfile], named("dir"), on_directory: true),
    entries("Dir", Kind::List, %w[new open cd], path(0, "path"), on_directory: true),
    entries("Dir", Kind::List, %w[each each_child entries children], path(0, "dirname"), on_directory: true),
    entries("Dir", Kind::List, %w[glob], rest(0, "patterns"), on_directory: true),
    entries("Dir", Kind::Test, %w[exists? empty?], path(0, "path")),
    entries("Dir", Kind::Write, %w[mkdir mkdir_p], path(0, "path", destination: true), on_directory: true),
    entries("Dir", Kind::Delete, %w[delete delete?], path(0, "path"), on_directory: true),
    entries("FileUtils", Kind::List, %w[cd], path(0, "path"), on_directory: true),
    entries("FileUtils", Kind::Read, %w[cmp], path(0, "filename1"), path(1, "filename2")),
    entries("FileUtils", Kind::Write, %w[touch], path(0, "path", "paths", destination: true), on_directory: true),
    entries("FileUtils", Kind::Write, %w[mkdir mkdir_p], path(0, "path", "paths", destination: true), on_directory: true),
    entries("FileUtils", Kind::Move, %w[cp], path(0, "src_path", "srcs"), path(1, "dest", destination: true), on_directory: true),
    entries("FileUtils", Kind::Move, %w[cp_r], path(0, "src_path"), path(1, "dest_path", destination: true), on_directory: true),
    entries("FileUtils", Kind::Move, %w[ln ln_s ln_sf], path(0, "src_path", "src_paths"), path(1, "dest_path", "dest_dir", destination: true), on_directory: true),
    entries("FileUtils", Kind::Move, %w[mv], path(0, "src_path", "srcs"), path(1, "dest_path", "dest", destination: true), on_directory: true),
    entries("FileUtils", Kind::Delete, %w[rm rm_f], path(0, "path", "paths")),
    entries("FileUtils", Kind::Delete, %w[rm_r rm_rf rmdir], path(0, "path", "paths"), on_directory: true),
  ].flatten

  INDEX = ENTRIES.group_by(&.method)

  def self.lookup(call : Crystal::Call, frame : Flow::Frame) : Entry?
    candidates = INDEX[call.name]?
    return unless candidates && call.obj

    entry = candidates.find { |candidate| Flow.constant_named?(call.obj, candidate.type, frame) }
    entry && resolve_mode(entry, call)
  end

  def self.arguments(call : Crystal::Call, param : Param) : Array(Crystal::ASTNode)
    found = Array(Crystal::ASTNode).new
    position = param.position
    if position
      param.rest ? found.concat(call.args.skip(position)) : call.args[position]?.try { |argument| found << argument }
    end
    call.named_args.try(&.each { |argument| found << argument.value if argument.name.in?(param.names) })
    found
  end

  private def self.entries(type : String, kind : Kind, methods : Array(String), *params : Param, on_directory : Bool = false, moded : Bool = false) : Array(Entry)
    methods.map { |method| Entry.new(type, method, kind, params.to_a, on_directory, moded) }
  end

  private def self.path(position : Int32, *names : String, destination : Bool = false) : Param
    Param.new(position, names.to_a, destination)
  end

  private def self.rest(position : Int32, *names : String) : Param
    Param.new(position, names.to_a, rest: true)
  end

  private def self.named(*names : String) : Param
    Param.new(nil, names.to_a)
  end

  private def self.resolve_mode(entry : Entry, call : Crystal::Call) : Entry
    return entry unless entry.moded

    mode = call.named_args.try(&.find { |argument| argument.name == MODE_ARGUMENT }).try(&.value) || call.args[MODE_POSITION]?
    writing = mode.is_a?(Crystal::StringLiteral) && WRITE_MODE.matches?(mode.value)
    writing ? entry.copy_with(kind: Kind::Write) : entry
  end
end
