require "../../spec_helper"
require "file_utils"

private class CountedFiles < Flow::MemoryFiles
  getter library_reads = 0

  def library_paths : Array(String)
    @library_reads += 1
    super
  end
end

module Ameba::Security::Flow
  describe Project do
    describe "#paths" do
      it "lists production files, sorted" do
        project = project_of({
          "src/b.cr" => "", "src/a.cr" => "", "src/deep/c.cr" => "", "bin/tool.cr" => "", "main.cr" => "",
        })
        project.paths.should eq %w[bin/tool.cr main.cr src/a.cr src/b.cr src/deep/c.cr]
      end

      it "leaves out dependencies" do
        project_of({"lib/dep/dep.cr" => "", "src/a.cr" => ""}).paths.should eq %w[src/a.cr]
      end

      it "keeps a nested folder that is named lib" do
        project_of({"src/lib/a.cr" => ""}).paths.should eq %w[src/lib/a.cr]
      end

      it "leaves out folders that start with a dot" do
        project_of({".hidden/a.cr" => "", "src/.cache/b.cr" => "", "src/c.cr" => ""}).paths.should eq %w[src/c.cr]
      end

      it "leaves out test and sample folders and spec files" do
        files = {
          "spec/a.cr" => "", "test/b.cr" => "", "examples/c.cr" => "", "src/d_spec.cr" => "",
          "samples/e.cr" => "", "benchmark/f.cr" => "", "src/g.cr" => "",
        }
        project_of(files).paths.should eq %w[src/g.cr]
      end

      it "keeps a test folder below the source folder" do
        project_of({"src/spec/a.cr" => ""}).paths.should eq %w[src/spec/a.cr]
      end

      it "leaves out other file types" do
        project_of({"src/a.ecr" => "", "src/b.cr" => ""}).paths.should eq %w[src/b.cr]
      end
    end

    describe "#ast" do
      it "gives the parsed code" do
        project_of({"src/a.cr" => "def run\nend"}).ast("src/a.cr").should be_a(Crystal::ASTNode)
      end

      it "does not keep the tree" do
        project = project_of({"src/a.cr" => "def run\nend"})
        project.ast("src/a.cr").should_not be(project.ast("src/a.cr"))
        project.ast("src/a.cr").to_s.should eq project.ast("src/a.cr").to_s
      end

      it "gives nil for a file that does not parse" do
        project_of({"src/a.cr" => "def run(\n"}).ast("src/a.cr").should be_nil
      end

      it "gives nil for a path that is not in the project" do
        project_of({"spec/a.cr" => "def run\nend"}).ast("spec/a.cr").should be_nil
        project_of({"src/a.cr" => ""}).ast("src/none.cr").should be_nil
      end

      it "keeps going after a file that does not parse" do
        project = project_of({"src/a.cr" => "def run(\n", "src/b.cr" => "def go\nend"})
        project.ast("src/b.cr").should_not be_nil
      end
    end

    describe "#text" do
      it "gives the text of a production file" do
        project_of({"src/a.cr" => "def run\nend"}).text("src/a.cr").should eq "def run\nend"
      end

      it "gives nil for a path that is not in the project" do
        project_of({"spec/a.cr" => "x"}).text("spec/a.cr").should be_nil
        project_of({"src/a.cr" => "x"}).text("src/none.cr").should be_nil
      end
    end

    describe "#definition_count" do
      files = {
        "src/a.cr"  => "class A\n  def run\n  end\n  def self.run\n  end\nend",
        "src/b.cr"  => "def run\nend\ndef go\nend",
        "spec/c.cr" => "def run\nend\ndef only_in_spec\nend",
        "lib/d.cr"  => "def run\nend",
      }

      it "counts instance and class methods of every production file" do
        project_of(files).definition_count("run").should eq 3
        project_of(files).definition_count("go").should eq 1
      end

      it "gives zero for an unknown name" do
        project_of(files).definition_count("only_in_spec").should eq 0
        project_of(files).definition_count("missing").should eq 0
      end

      it "can leave out one file" do
        project_of(files).definition_count("run", except: "src/a.cr").should eq 1
        project_of(files).definition_count("go", except: "src/a.cr").should eq 1
        project_of(files).definition_count("go", except: "src/none.cr").should eq 1
      end
    end

    describe "#dependency_name?" do
      project = project_of({
        "lib/dep/src/dep.cr"     => "class Dep\n  def fetch_all\n  end\n  def self.build!(x)\n  end\n  private def hidden?\n  end\nend",
        "lib/dep/spec/a_spec.cr" => "def from_spec_of_dependency\nend",
        "src/a.cr"               => "def own_method\nend",
      })

      it "knows the names that a dependency defines" do
        project.dependency_name?("fetch_all").should be_true
        project.dependency_name?("build!").should be_true
        project.dependency_name?("hidden?").should be_true
      end

      it "does not know names of the project itself" do
        project.dependency_name?("own_method").should be_false
        project.dependency_name?("missing").should be_false
      end
    end

    describe "#declarations" do
      files = {"src/a.cr" => "class A\n  def run\n  end\nend", "src/b.cr" => "run", "src/c.cr" => "def running\nend", "spec/d.cr" => "def run\nend", "src/f.cr" => "class F\n  def run\n  end\nend"}

      it "gives the methods of all files" do
        project_of(files).declarations("run").methods.map(&.type_name).should eq %w[A F]
        project_of(files).declarations("missing").methods.should be_empty
      end

      it "takes the given version of a file" do
        version = FileDeclarations.new(Crystal::Parser.parse("class B\n  def run\n  end\n  def run(x)\n  end\nend"), "src/a.cr")
        project_of(files).declarations("run", version).methods.map(&.type_name).should eq %w[F B B]
      end

      it "works out a name only once" do
        project = project_of(files)
        project.declarations("run").should be(project.declarations("run"))
      end

      it "reads the dependencies only for a name that the project declares" do
        counted = CountedFiles.new({"src/a.cr" => "def run(x)\n  stop(x)\nend"})
        project = Project.new("app", counted)
        project.declarations("stop")
        counted.library_reads.should eq 0
        project.declarations("run")
        counted.library_reads.should eq 1
      end

      it "gives nothing when a file with the name does not parse" do
        broken = project_of(files.merge({"src/e.cr" => "def run(\n"}))
        broken.declarations("run").methods.should be_empty
        broken.declarations("running").methods.should_not be_empty
        broken.declarations("run", FileDeclarations.new(Crystal::Nop.new, "src/e.cr")).methods.should_not be_empty
      end
    end

    describe "#unchanged?" do
      it "compares the text with that of the file" do
        project = project_of({"src/a.cr" => "def run\nend", "spec/a_spec.cr" => ""})
        project.unchanged?("src/a.cr", "def run\nend").should be_true
        project.unchanged?("src/a.cr", "def run\nend\n").should be_false
        project.unchanged?("src/b.cr", "").should be_false
        project.unchanged?("spec/a_spec.cr", "").should be_false
      end
    end

    describe "files on disk" do
      it "reads the files of a root from disk" do
        project = Project.new(Dir.current, DiskFiles.new(Dir.current))
        project.paths.should contain("src/ameba-security/flow/project.cr")
        project.paths.should_not contain("spec/ameba-security/flow/project_spec.cr")
        project.paths.none?(&.starts_with?("lib/")).should be_true
        project.ast("src/ameba-security/flow/project.cr").should_not be_nil
        project.dependency_name?("initialize").should be_true
      end

      it "reads a dependency that is a link, but no link inside of it" do
        root = File.join(File.realpath(Dir.tempdir), "ameba-security-#{Random::Secure.hex(8)}")
        begin
          Dir.mkdir_p(File.join(root, "app/lib"))
          Dir.mkdir_p(File.join(root, "dep/src"))
          File.write(File.join(root, "dep/src/dep.cr"), "def fetch_all\nend")
          File.symlink("../../dep", File.join(root, "app/lib/dep"))
          File.symlink("../../app", File.join(root, "dep/src/app"))
          files = DiskFiles.new(File.join(root, "app"))
          files.library_paths.should eq %w[lib/dep/src/dep.cr]
          Project.new("app", files).dependency_name?("fetch_all").should be_true
        ensure
          FileUtils.rm_rf(root)
        end
      end

      it "reads the files behind a link in a source folder" do
        root = File.join(File.realpath(Dir.tempdir), "ameba-security-#{Random::Secure.hex(8)}")
        begin
          Dir.mkdir_p(File.join(root, "app/src"))
          Dir.mkdir_p(File.join(root, "shared"))
          File.write(File.join(root, "app/src/a.cr"), "class A\n  property pinned : Bool\n  property page : Int32\nend")
          File.write(File.join(root, "shared/b.cr"), "class B\n  property pinned : String\nend")
          File.symlink("../../shared", File.join(root, "app/src/shared"))
          File.symlink("../../shared/b.cr", File.join(root, "app/src/b.cr"))
          File.symlink("../app", File.join(root, "shared/app"))
          File.symlink("itself", File.join(root, "app/src/itself"))
          File.symlink("missing.cr", File.join(root, "app/src/missing.cr"))
          files = DiskFiles.new(File.join(root, "app"))
          files.paths.should eq %w[src/a.cr]
          files.linked_paths.sort!.should eq %w[src/b.cr src/shared/b.cr]
          project = Project.new("app", files)
          project.declarations("pinned").member_types.should be_empty
          project.declarations("page").member_types.map(&.to_s).should eq %w[Int32]
        ensure
          FileUtils.rm_rf(root)
        end
      end

      it "has no dependencies without a folder for them" do
        DiskFiles.new(File.tempname).library_paths.should be_empty
      end
    end
  end
end
