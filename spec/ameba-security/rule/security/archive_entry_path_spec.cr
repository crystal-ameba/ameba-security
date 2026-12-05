require "../../../spec_helper"

module Ameba::Rule::Security
  describe ArchiveEntryPath do
    msg = ArchiveEntryPath::MSG
    subject = ArchiveEntryPath.new
    configured = ArchiveEntryPath.from_yaml("Sanitizers: [Names.clean]")

    describe "entry names" do
      it "flags an interpolated entry name" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          reader.each_entry do |entry|
            File.write("#{target}/#{entry.filename}", entry.io.gets_to_end)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags both branches of a path held in a local" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          reader.each_entry do |entry|
            path = "#{target}/#{entry.filename}"
            if entry.dir?
              Dir.mkdir_p(path)
            # ^^^^^^^^^^^^^^^^^ error: %{msg}
            else
              File.write(path, entry.io.gets_to_end)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a file opened for writing" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          reader.each_entry do |entry|
            path = File.join(target, entry.name)
            File.open(path, "w") { |file| IO.copy(entry.io, file) }
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a name copied to a local" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          reader.each_entry do |header, io|
            name = header.name
            File.write(Path[target] / name, io.gets_to_end)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags the path of an entry" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          reader.each_entry do |entry|
            File.new(target + "/" + entry.path, "w")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a file utils call" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          reader.each_entry do |entry|
            FileUtils.mkdir_p(File.join(target, entry.filename))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags an entries loop on a reader" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          zip.entries.each do |entry|
            File.write("#{target}/#{entry.filename}", entry.io.gets_to_end)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores an entries loop on a constant" do
        expect_no_issues subject, <<-'CRYSTAL'
          Dir.entries(target).each do |entry|
            File.write("#{target}/#{entry.name}", "")
          end
          CRYSTAL
      end

      it "ignores a name outside of an entry loop" do
        expect_no_issues subject, <<-'CRYSTAL'
          items.each do |entry|
            File.write("#{target}/#{entry.name}", "")
          end
          CRYSTAL
      end

      it "ignores entries read into memory" do
        expect_no_issues subject, <<-'CRYSTAL'
          reader.each_entry do |entry|
            contents[entry.filename] = entry.io.gets_to_end
            File.write("#{target}/index", entry.filename)
          end
          CRYSTAL
      end

      it "ignores a write with a constant path" do
        expect_no_issues subject, <<-'CRYSTAL'
          reader.each_entry do |entry|
            File.write("#{target}/data", entry.io.gets_to_end)
          end
          CRYSTAL
      end

      it "ignores calls that do not write" do
        expect_no_issues subject, <<-'CRYSTAL'
          reader.each_entry do |entry|
            File.exists?("#{target}/#{entry.filename}")
          end
          CRYSTAL
      end
    end

    describe "containment" do
      it "allows a base name" do
        expect_no_issues subject, <<-CRYSTAL
          reader.each_entry do |entry|
            File.write(File.join(target, File.basename(entry.filename)), entry.io.gets_to_end)
          end
          CRYSTAL
      end

      it "allows an extension only" do
        expect_no_issues subject, <<-'CRYSTAL'
          reader.each_entry do |entry|
            File.write("#{target}/data#{File.extname(entry.filename)}", entry.io.gets_to_end)
          end
          CRYSTAL
      end

      it "allows a configured sanitiser" do
        expect_no_issues configured, <<-CRYSTAL
          reader.each_entry do |entry|
            File.write(File.join(target, Names.clean(entry.filename)), entry.io.gets_to_end)
          end
          CRYSTAL
      end

      it "allows an expanded path checked against the target" do
        expect_no_issues subject, <<-CRYSTAL
          def extract(reader, target)
            reader.each_entry do |entry|
              path = File.expand_path(entry.filename, target)
              raise "invalid entry" unless path.starts_with?(target + File::SEPARATOR)
              File.write(path, entry.io.gets_to_end)
            end
          end
          CRYSTAL
      end

      it "allows a relative_to check" do
        expect_no_issues subject, <<-CRYSTAL
          def extract(reader, target)
            reader.each_entry do |entry|
              path = Path[entry.filename].expand(target)
              next unless path.relative_to?(target)
              File.write(path, entry.io.gets_to_end)
            end
          end
          CRYSTAL
      end

      it "allows a guard on parent segments" do
        expect_no_issues subject, <<-'CRYSTAL'
          def extract(reader, target)
            reader.each_entry do |entry|
              raise "invalid entry" if entry.filename.includes?("..")
              File.write("#{target}/#{entry.filename}", entry.io.gets_to_end)
            end
          end
          CRYSTAL
      end

      it "does not accept an expand without a check" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def extract(reader, target)
            reader.each_entry do |entry|
              File.write(File.expand_path(entry.filename, target), entry.io.gets_to_end)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end
    end

    describe "scope" do
      it "skips spec files" do
        expect_no_issues subject, <<-'CRYSTAL', path: "src/extract_spec.cr"
          reader.each_entry do |entry|
            File.write("#{target}/#{entry.filename}", entry.io.gets_to_end)
          end
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-'CRYSTAL'
          {% for name in names %}
            reader.each_entry do |entry|
              File.write("#{target}/#{entry.filename}", "")
            end
          {% end %}
          CRYSTAL
      end
    end
  end
end
