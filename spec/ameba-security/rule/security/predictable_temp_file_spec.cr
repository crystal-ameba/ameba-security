require "../../../spec_helper"

module Ameba::Rule::Security
  describe PredictableTempFile do
    named = PredictableTempFile::MSG_TEMPNAME
    fixed = PredictableTempFile::MSG_LITERAL
    subject = PredictableTempFile.new
    medium = PredictableTempFile.from_yaml("MinConfidence: Medium")
    low = PredictableTempFile.from_yaml("MinConfidence: Low")
    allowed = PredictableTempFile.from_yaml("{MinConfidence: Low, AllowedPaths: [/tmp/app-sock/]}")

    describe "generated names" do
      it "reports nothing by default" do
        expect_no_issues subject, <<-CRYSTAL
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
          path = File.tempname("app", ".sock")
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

      it "does not flag a name that has a folder argument" do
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
          Dir.mkdir_p("/tmp/app/cache")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an interpolation that starts with the folder" do
        expect_issue low, <<-'CRYSTAL', msg: fixed
          File.write("/tmp/app-#{name}.log", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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
          path = "/tmp/app.pid"
          File.write(path, pid)
          # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a socket server" do
        expect_issue low, <<-CRYSTAL, msg: fixed
          server = UNIXServer.new("/tmp/app.sock")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag a path that only mentions the folder later" do
        expect_no_issues low, <<-'CRYSTAL'
          File.write("#{root}/tmp/app.log", data)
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
          File.write("/tmp/app-sock/main.sock", data)
          CRYSTAL
      end

      it "still flags other paths when some are allowed" do
        expect_issue allowed, <<-CRYSTAL, msg: fixed
          File.write("/tmp/other.txt", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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
