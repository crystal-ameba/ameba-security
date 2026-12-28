require "../../../spec_helper"

module Ameba::Rule::Security
  describe ArchiveEntryPath do
    msg = ArchiveEntryPath::MSG
    may_msg = ArchiveEntryPath::MSG_MAY
    subject = ArchiveEntryPath.new
    medium = ArchiveEntryPath.from_yaml("MinConfidence: Medium")
    configured = ArchiveEntryPath.from_yaml("ExtraSanitizers: [Names.clean]")

    describe "zip readers" do
      it "flags an entry of an opened reader" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          Compress::Zip::Reader.open("input.zip") do |reader|
            reader.each_entry do |entry|
              File.write("#{target}/#{entry.filename}", entry.io.gets_to_end)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags an entry of a reader created in the method" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          reader = Compress::Zip::Reader.new(io)
          reader.each_entry do |entry|
            File.write(File.join(target, entry.filename), entry.io.gets_to_end)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags an entry of a reader that is a typed parameter" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def extract(reader : Compress::Zip::Reader, target : String)
            reader.each_entry do |entry|
              File.write(File.join(target, entry.filename), entry.io.gets_to_end)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags an entry of an optional typed parameter" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def extract(reader : Compress::Zip::Reader?, target : String)
            reader.each_entry do |entry|
              File.write(File.join(target, entry.filename), entry.io.gets_to_end)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a reader written through an alias" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          alias Archive = Compress::Zip::Reader

          Archive.open("input.zip") do |reader|
            reader.each_entry do |entry|
              File.write(File.join(target, entry.filename), entry.io.gets_to_end)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags the entry that next_entry returns" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          reader = Compress::Zip::Reader.new(io)
          while entry = reader.next_entry
            File.write(File.join(target, entry.filename), entry.io.gets_to_end)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a name copied to a local" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              name = entry.filename
              File.write(Path[target] / name, entry.io.gets_to_end)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags both branches of a path held in a local" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          Compress::Zip::Reader.open(io) do |reader|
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
          end
          CRYSTAL
      end

      it "ignores the name member of a zip entry" do
        expect_no_issues subject, <<-CRYSTAL
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.write(File.join(target, entry.name), entry.io.gets_to_end)
            end
          end
          CRYSTAL
      end
    end

    describe "zip files" do
      it "flags the entries of a zip file" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Compress::Zip::File.open("input.zip") do |zip|
            zip.entries.each do |entry|
              File.write(File.join(target, entry.filename), "")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags every block method that walks the entries" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          file = Compress::Zip::File.new("input.zip")
          file.entries.map do |entry|
            File.write(File.join(target, entry.filename), "")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          file.entries.each_with_index do |entry, index|
            Dir.mkdir_p(File.join(target, entry.filename))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          file.entries.select { |entry| File.write(File.join(target, entry.filename), "") }
                                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "ignores each_entry on a zip file" do
        expect_no_issues subject, <<-CRYSTAL
          Compress::Zip::File.open("input.zip") do |zip|
            zip.each_entry do |entry|
              File.write(File.join(target, entry.filename), "")
            end
          end
          CRYSTAL
      end
    end

    describe "tar readers" do
      it "flags the name of a tar entry" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Crystar::Reader.open(io) do |tar|
            tar.each_entry do |entry|
              File.write(File.join(target, entry.name), "")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a tar entry that next_entry returns" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          tar = Crystar::Reader.new(io)
          while entry = tar.next_entry
            File.write(File.join(target, entry.name), "")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores the filename member of a tar entry" do
        expect_no_issues subject, <<-CRYSTAL
          Crystar::Reader.open(io) do |tar|
            tar.each_entry do |entry|
              File.write(File.join(target, entry.filename), "")
            end
          end
          CRYSTAL
      end
    end

    describe "readers of unknown type" do
      it "reports an entry loop on an unknown value at medium confidence" do
        expect_issue medium, <<-CRYSTAL, may_msg: may_msg
          reader.each_entry do |entry|
            File.write(File.join(target, entry.filename), "")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
          end
          CRYSTAL
      end

      it "does not show an entry loop on an unknown value by default" do
        expect_no_issues subject, <<-CRYSTAL
          reader.each_entry do |entry|
            File.write(File.join(target, entry.filename), "")
          end
          CRYSTAL
      end

      it "reports next_entry on an unknown value at medium confidence" do
        expect_issue medium, <<-CRYSTAL, may_msg: may_msg
          while entry = reader.next_entry
            File.write(File.join(target, entry.name), "")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
          end
          CRYSTAL
      end

      it "reports an entries loop on an unknown value at medium confidence" do
        expect_issue medium, <<-CRYSTAL, may_msg: may_msg
          zip.entries.each do |entry|
            File.write(File.join(target, entry.filename), "")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
          end
          CRYSTAL
      end

      it "does not take a reader with a look-alike name for a zip reader" do
        expect_no_issues subject, <<-CRYSTAL
          Other::Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.write(File.join(target, entry.filename), "")
            end
          end
          CRYSTAL
      end

      it "ignores an entries loop on a constant" do
        expect_no_issues medium, <<-'CRYSTAL'
          Dir.entries(target).each do |entry|
            File.write("#{target}/#{entry.name}", "")
          end
          CRYSTAL
      end

      it "ignores a name outside of an entry loop" do
        expect_no_issues medium, <<-'CRYSTAL'
          items.each do |entry|
            File.write("#{target}/#{entry.name}", "")
          end
          CRYSTAL
      end

      it "ignores the path member of an entry" do
        expect_no_issues medium, <<-CRYSTAL
          reader.each_entry do |entry|
            File.new(target + "/" + entry.path, "w")
          end
          CRYSTAL
      end
    end

    describe "sinks" do
      it "flags a file utils call" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              FileUtils.mkdir_p(File.join(target, entry.filename))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a file opened for writing" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.open(File.join(target, entry.filename), "w") { |file| IO.copy(entry.io, file) }
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags the destination of a copy, a rename and a link" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.copy("source.bin", File.join(target, entry.filename))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              File.rename("source.bin", File.join(target, entry.filename))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              File.symlink("source.bin", File.join(target, entry.filename))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a touch and a permission change" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.touch(File.join(target, entry.filename))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              File.chmod(File.join(target, entry.filename), 0o600)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "ignores a file opened for reading" do
        expect_no_issues subject, <<-CRYSTAL
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.open(File.join(target, entry.filename)) { |file| file.gets }
            end
          end
          CRYSTAL
      end

      it "ignores calls that only read, delete or test" do
        expect_no_issues subject, <<-CRYSTAL
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.read(File.join(target, entry.filename))
              File.delete(File.join(target, entry.filename))
              File.exists?(File.join(target, entry.filename))
            end
          end
          CRYSTAL
      end

      it "ignores entries read into memory" do
        expect_no_issues subject, <<-'CRYSTAL'
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              contents[entry.filename] = entry.io.gets_to_end
              File.write("#{target}/index", entry.filename)
            end
          end
          CRYSTAL
      end

      it "ignores a write with a constant path" do
        expect_no_issues subject, <<-'CRYSTAL'
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.write("#{target}/data", entry.io.gets_to_end)
            end
          end
          CRYSTAL
      end

      it "ignores a call of another receiver" do
        expect_no_issues subject, <<-CRYSTAL
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              Other::File.write(File.join(target, entry.filename), "")
              store.write(File.join(target, entry.filename), "")
            end
          end
          CRYSTAL
      end
    end

    describe "indirect names" do
      it "reports a name that passed through a method of the project at medium confidence" do
        expect_issue medium, <<-CRYSTAL, may_msg: may_msg
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.write(layout.target_for(entry.filename), "")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
            end
          end
          CRYSTAL
      end

      it "does not show a name that passed through a method of the project by default" do
        expect_no_issues subject, <<-CRYSTAL
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.write(layout.target_for(entry.filename), "")
            end
          end
          CRYSTAL
      end
    end

    describe "containment" do
      it "allows a base name" do
        expect_no_issues subject, <<-CRYSTAL
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.write(File.join(target, File.basename(entry.filename)), entry.io.gets_to_end)
            end
          end
          CRYSTAL
      end

      it "does not accept a base name for a call that also acts on folders" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              FileUtils.cp_r(source, File.join(target, File.basename(entry.filename)))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              Dir.mkdir_p(File.join(target, Path[entry.filename].stem))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "allows an extension only" do
        expect_no_issues subject, <<-'CRYSTAL'
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.write("#{target}/data#{File.extname(entry.filename)}", entry.io.gets_to_end)
              File.write("#{target}/data#{Path[entry.filename].extension}", entry.io.gets_to_end)
            end
          end
          CRYSTAL
      end

      it "allows a configured sanitiser" do
        expect_no_issues configured, <<-CRYSTAL
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.write(File.join(target, Names.clean(entry.filename)), entry.io.gets_to_end)
            end
          end
          CRYSTAL
      end

      it "lowers an expanded path that is checked against the target" do
        expect_no_issues subject, <<-CRYSTAL
          def extract(reader : Compress::Zip::Reader, target)
            reader.each_entry do |entry|
              path = File.expand_path(entry.filename, target)
              raise "invalid entry" unless path.starts_with?(target + File::SEPARATOR)
              File.write(path, entry.io.gets_to_end)
            end
          end
          CRYSTAL
      end

      it "lowers an expanded path that is checked against the expanded target" do
        expect_no_issues subject, <<-CRYSTAL
          def extract(reader : Compress::Zip::Reader, target)
            root = File.expand_path(target).rchop('/')
            reader.each_entry do |entry|
              path = File.expand_path(entry.filename, root)
              raise "invalid entry" unless path.starts_with?(root + File::SEPARATOR)
              File.write(path, entry.io.gets_to_end)
            end
          end
          CRYSTAL
      end

      it "shows a checked path at medium confidence" do
        expect_issue medium, <<-CRYSTAL, may_msg: may_msg
          def extract(reader : Compress::Zip::Reader, target)
            reader.each_entry do |entry|
              path = File.expand_path(entry.filename, target)
              raise "invalid entry" unless path.starts_with?(target + File::SEPARATOR)
              File.write(path, entry.io.gets_to_end)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
            end
          end
          CRYSTAL
      end

      it "does not take relative_to? for a containment check" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def extract(reader : Compress::Zip::Reader, target)
            reader.each_entry do |entry|
              path = Path[entry.filename].expand(target)
              next unless path.relative_to?(target)
              File.write(path, entry.io.gets_to_end)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "allows a guard on parent segments" do
        expect_no_issues subject, <<-'CRYSTAL'
          def extract(reader : Compress::Zip::Reader, target)
            reader.each_entry do |entry|
              raise "invalid entry" if entry.filename.includes?("..")
              File.write("#{target}/#{entry.filename}", entry.io.gets_to_end)
            end
          end
          CRYSTAL
      end

      it "does not count a check that follows the write" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def extract(reader : Compress::Zip::Reader, target)
            reader.each_entry do |entry|
              path = File.expand_path(entry.filename, target)
              File.write(path, entry.io.gets_to_end)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              raise "invalid entry" unless path.starts_with?(target + File::SEPARATOR)
            end
          end
          CRYSTAL
      end

      it "does not count a check on an unrelated value" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          def extract(reader : Compress::Zip::Reader, target, other)
            reader.each_entry do |entry|
              raise "invalid" if other.includes?("..")
              File.write("#{target}/#{entry.filename}", entry.io.gets_to_end)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "does not count an expansion that has no check" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def extract(reader : Compress::Zip::Reader, target)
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
          Compress::Zip::Reader.open(io) do |reader|
            reader.each_entry do |entry|
              File.write("#{target}/#{entry.filename}", entry.io.gets_to_end)
            end
          end
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-'CRYSTAL'
          {% for name in names %}
            Compress::Zip::Reader.open(io) do |reader|
              reader.each_entry do |entry|
                File.write("#{target}/#{entry.filename}", "")
              end
            end
          {% end %}
          CRYSTAL
      end
    end
  end
end
