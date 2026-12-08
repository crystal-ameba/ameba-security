require "../../../spec_helper"

module Ameba::Rule::Security
  describe PredictableTempFile do
    named = PredictableTempFile::MSG_TEMPNAME
    fixed = PredictableTempFile::MSG_LITERAL
    high = PredictableTempFile.from_yaml("MinConfidence: High")
    medium = PredictableTempFile.from_yaml("MinConfidence: Medium")
    low = PredictableTempFile.from_yaml("MinConfidence: Low")
    allowed = PredictableTempFile.from_yaml("{MinConfidence: Low, AllowedPaths: [/tmp/service/]}")

    describe "generated names" do
      it "reports nothing at high confidence" do
        expect_no_issues high, <<-CRYSTAL
          path = File.tempname("report", ".txt")
          File.write(path, data)
          CRYSTAL
      end

      it "is hidden at medium" do
        expect_no_issues medium, <<-CRYSTAL
          path = File.tempname("report", ".txt")
          File.write(path, data)
          CRYSTAL
      end

      it "flags a name that is written" do
        expect_issue low, <<-CRYSTAL, msg: named
          path = File.tempname("report", ".txt")
          File.write(path, data)
          # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a name that is opened for writing" do
        expect_issue low, <<-CRYSTAL, msg: named
          path = File.tempname
          File.open(path, "w") { |file| file.print(data) }
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a name that is opened with a mode argument" do
        expect_issue low, <<-CRYSTAL, msg: named
          path = File.tempname
          File.open(path, mode: "a") { |file| file.print(data) }
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags touch, chmod and symlink targets" do
        expect_issue low, <<-CRYSTAL, msg: named
          path = File.tempname
          File.touch(path)
          # ^^^^^^^^^^^^^^ error: %{msg}
          File.chmod(path, 0o600)
          # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          FileUtils.touch(path)
          # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          File.symlink("target", path)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a socket server" do
        expect_issue low, <<-CRYSTAL, msg: named
          path = File.tempname("service", ".sock")
          server = UNIXServer.new(path)
                 # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the name used inside an interpolation" do
        expect_issue low, <<-'CRYSTAL', msg: named
          base = File.tempname
          File.write("#{base}.log", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the name used in a joined path" do
        expect_issue low, <<-CRYSTAL, msg: named
          base = File.tempname
          File.write(File.join(base, "out.txt"), data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a name assigned before a conditional" do
        expect_issue low, <<-CRYSTAL, msg: named
          path = File.tempname
          path = File.tempname("other") if retry
          File.write(path, data)
          # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a name inside a method" do
        expect_issue low, <<-CRYSTAL, msg: named
          def save(data)
            path = File.tempname
            File.write(path, data)
          # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not flag a name that is only created" do
        expect_no_issues low, <<-CRYSTAL
          path = File.tempname
          puts path
          CRYSTAL
      end

      it "does not flag a read mode" do
        expect_no_issues low, <<-CRYSTAL
          path = File.tempname
          File.open(path) { |file| file.gets }
          File.open(path, "r") { |file| file.gets }
          CRYSTAL
      end

      it "does not flag a name that is given to Dir.mkdir with a mode" do
        expect_no_issues low, <<-CRYSTAL
          root = File.tempname("work")
          Dir.mkdir(root, 0o700)
          File.write(File.join(root, "out.txt"), data)
          CRYSTAL
      end

      it "flags a name that is given to Dir.mkdir_p" do
        expect_issue low, <<-CRYSTAL, msg: named
          root = File.tempname("work")
          Dir.mkdir_p(root)
          File.write(File.join(root, "out.txt"), data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag a name placed in a folder that is not shared" do
        expect_no_issues low, <<-CRYSTAL
          path = File.tempname("report", ".txt", dir: private_dir)
          File.write(path, data)
          CRYSTAL
      end

      it "does not flag the folder of a name" do
        expect_no_issues low, <<-CRYSTAL
          folder = File.dirname(File.tempname)
          File.write(File.join(folder, "out.txt"), data)
          CRYSTAL
      end

      it "does not flag tempfile" do
        expect_no_issues low, <<-CRYSTAL
          file = File.tempfile("report", ".txt")
          File.write(file.path, data)
          CRYSTAL
      end

      it "does not flag a name that is not generated here" do
        expect_no_issues low, <<-CRYSTAL
          File.write(path, data)
          CRYSTAL
      end
    end

    describe "fixed paths" do
      it "is hidden at medium" do
        expect_no_issues medium, <<-CRYSTAL
          File.write("/tmp/report.txt", data)
          CRYSTAL
      end

      it "flags a literal path in /tmp" do
        expect_issue low, <<-CRYSTAL, msg: fixed
          File.write("/tmp/report.txt", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a literal path in /var/tmp" do
        expect_issue low, <<-CRYSTAL, msg: fixed
          File.open("/var/tmp/report.txt", "a") { |file| file.print(data) }
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a folder created in /tmp" do
        expect_issue low, <<-CRYSTAL, msg: fixed
          Dir.mkdir_p("/tmp/report/cache")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an interpolation that starts with the folder" do
        expect_issue low, <<-'CRYSTAL', msg: fixed
          File.write("/tmp/report-#{name}.log", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a concatenation that starts with the folder" do
        expect_issue low, <<-CRYSTAL, msg: fixed
          File.write("/tmp/" + name, data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a path held in a variable" do
        expect_issue low, <<-CRYSTAL, msg: fixed
          path = "/tmp/report.pid"
          File.write(path, pid)
          # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a socket server" do
        expect_issue low, <<-CRYSTAL, msg: fixed
          server = UNIXServer.new("/tmp/service.sock")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag a path that only mentions the folder later" do
        expect_no_issues low, <<-'CRYSTAL'
          File.write("#{root}/tmp/report.log", data)
          CRYSTAL
      end

      it "does not flag a read" do
        expect_no_issues low, <<-CRYSTAL
          File.read("/tmp/report.txt")
          File.open("/tmp/report.txt") { |file| file.gets }
          CRYSTAL
      end

      it "does not flag an allowed path" do
        expect_no_issues allowed, <<-CRYSTAL
          File.write("/tmp/service/main.sock", data)
          CRYSTAL
      end

      it "still flags other paths when some are allowed" do
        expect_issue allowed, <<-CRYSTAL, msg: fixed
          File.write("/tmp/other.txt", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "shared folders" do
      it "flags a path joined with the folder name" do
        expect_issue low, <<-CRYSTAL, fixed: fixed
          path = File.join("/tmp", "report.txt")
          File.write(path, data)
          # ^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "flags a path joined with Dir.tempdir" do
        expect_issue low, <<-CRYSTAL, fixed: fixed
          File.write(File.join(Dir.tempdir, "report.txt"), data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "flags a path joined with Dir.tempdir and a process number" do
        expect_issue low, <<-'CRYSTAL', fixed: fixed
          File.write(File.join(Dir.tempdir, "report-#{Process.pid}"), data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "flags a path that starts with Dir.tempdir in an interpolation" do
        expect_issue low, <<-'CRYSTAL', fixed: fixed
          File.write("#{Dir.tempdir}/report.txt", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "flags a path built with the path operator" do
        expect_issue low, <<-CRYSTAL, fixed: fixed
          File.write(Path[Dir.tempdir] / "report.txt", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "flags a path built from the shared folder in a variable" do
        expect_issue low, <<-CRYSTAL, fixed: fixed
          folder = Dir.tempdir
          File.write(File.join(folder, "report.txt"), data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "does not flag a path with a part from Random::Secure" do
        expect_no_issues low, <<-'CRYSTAL'
          path = File.join(Dir.tempdir, "report-#{Random::Secure.hex(8)}.txt")
          File.write(path, data)
          CRYSTAL
      end

      it "does not flag a path with a random UUID" do
        expect_no_issues low, <<-'CRYSTAL'
          id = UUID.random
          File.write("/tmp/report-#{id}.txt", data)
          CRYSTAL
      end

      it "still flags a path with a UUID from a generator the caller passes" do
        expect_issue low, <<-'CRYSTAL', fixed: fixed
          File.write("/tmp/report-#{UUID.random(Random.new(1))}.txt", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          File.write("/tmp/report-#{UUID.random(random: generator)}.txt", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "still flags a path with a number from the plain generator" do
        expect_issue low, <<-'CRYSTAL', fixed: fixed
          File.write("/tmp/report-#{Random.rand(100)}.txt", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "does not flag Dir.tempdir that is not the start of the path" do
        expect_no_issues low, <<-CRYSTAL
          File.write(File.join("data", Dir.tempdir), data)
          CRYSTAL
      end

      it "does not flag a folder that only starts with the same letters" do
        expect_no_issues low, <<-CRYSTAL
          File.write("/tmpfiles/report.txt", data)
          CRYSTAL
      end
    end

    describe "more sinks" do
      it "flags a file created with File.new" do
        expect_issue low, <<-CRYSTAL, fixed: fixed
          file = File.new("/tmp/report.txt", "w")
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "flags the destination of a copy" do
        expect_issue low, <<-CRYSTAL, fixed: fixed
          File.copy(source, "/tmp/report.bin")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "flags the destination of a rename" do
        expect_issue low, <<-CRYSTAL, fixed: fixed
          File.rename(source, "/tmp/report.bin")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "flags the destination of a file utils copy" do
        expect_issue low, <<-CRYSTAL, fixed: fixed
          FileUtils.cp(source, "/tmp/report.bin")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "flags the link name of a symlink" do
        expect_issue low, <<-CRYSTAL, fixed: fixed
          File.symlink(source, "/tmp/current")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "flags a generated name that is copied to" do
        expect_issue low, <<-CRYSTAL, named: named
          path = File.tempname
          File.copy(source, path)
          # ^^^^^^^^^^^^^^^^^^^^^ error: %{named}
          CRYSTAL
      end

      it "flags a folder made with file utils" do
        expect_issue low, <<-CRYSTAL, fixed: fixed
          FileUtils.mkdir_p("/tmp/report")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{fixed}
          CRYSTAL
      end

      it "does not flag the source of a copy" do
        expect_no_issues low, <<-CRYSTAL
          File.copy("/tmp/report.bin", target)
          CRYSTAL
      end

      it "does not flag a folder made with Dir.mkdir" do
        expect_no_issues low, <<-CRYSTAL
          Dir.mkdir("/tmp/report")
          CRYSTAL
      end

      it "does not flag a file opened for reading by name" do
        expect_no_issues low, <<-CRYSTAL
          File.new("/tmp/report.txt", mode: "r")
          CRYSTAL
      end

      it "does not flag tempfile in the shared folder" do
        expect_no_issues low, <<-CRYSTAL
          file = File.tempfile("report", dir: "/tmp")
          CRYSTAL
      end

      it "does not flag a look-alike receiver" do
        expect_no_issues low, <<-CRYSTAL
          Other::File.write("/tmp/report.txt", data)
          store.write("/tmp/report.txt", data)
          CRYSTAL
      end
    end

    describe "folder argument" do
      it "flags a generated name in the shared folder" do
        expect_issue low, <<-CRYSTAL, named: named
          path = File.tempname("report", ".txt", dir: "/tmp")
          File.write(path, data)
          # ^^^^^^^^^^^^^^^^^^^^ error: %{named}
          CRYSTAL
      end

      it "flags a generated name in Dir.tempdir" do
        expect_issue low, <<-CRYSTAL, named: named
          path = File.tempname(dir: Dir.tempdir)
          File.write(path, data)
          # ^^^^^^^^^^^^^^^^^^^^ error: %{named}
          CRYSTAL
      end

      it "does not flag a generated name in a private folder" do
        expect_no_issues low, <<-CRYSTAL
          folder = File.join(Dir.tempdir, "report")
          Dir.mkdir(folder, 0o700)
          path = File.tempname(dir: folder)
          File.write(path, data)
          CRYSTAL
      end

      it "flags a generated name in a folder made with open permissions" do
        expect_issue low, <<-CRYSTAL, named: named
          folder = File.join(Dir.tempdir, "report")
          Dir.mkdir(folder, 0o755)
          path = File.tempname(dir: folder)
          File.write(path, data)
          # ^^^^^^^^^^^^^^^^^^^^ error: %{named}
          CRYSTAL
      end

      it "flags a generated name in a folder made with a mode that is not a literal" do
        expect_issue low, <<-CRYSTAL, named: named
          folder = File.join(Dir.tempdir, "report")
          Dir.mkdir(folder, mode)
          path = File.tempname(dir: folder)
          File.write(path, data)
          # ^^^^^^^^^^^^^^^^^^^^ error: %{named}
          CRYSTAL
      end

      it "accepts a private mode given by name" do
        expect_no_issues low, <<-CRYSTAL
          folder = File.join(Dir.tempdir, "report")
          Dir.mkdir(folder, mode: 0o700)
          path = File.tempname(dir: folder)
          File.write(path, data)
          CRYSTAL
      end

      it "flags a name made with a private mode that still gives to the group" do
        expect_issue low, <<-CRYSTAL, named: named
          root = File.tempname("work")
          Dir.mkdir(root, 0o770)
          File.write(File.join(root, "out.txt"), data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{named}
          CRYSTAL
      end
    end

    describe "skipped code" do
      it "skips spec files" do
        expect_no_issues low, <<-CRYSTAL, path: "src/thing_spec.cr"
          File.write("/tmp/report.txt", data)
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues low, <<-CRYSTAL
          macro save
            File.write("/tmp/report.txt", data)
          end
          CRYSTAL
      end

      it "skips test folders" do
        expect_no_issues low, <<-CRYSTAL, path: "spec/support/helper.cr"
          File.write("/tmp/report.txt", data)
          CRYSTAL
      end
    end
  end
end
