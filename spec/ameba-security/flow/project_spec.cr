require "../../spec_helper"
require "file_utils"

private class CountedFiles < Flow::MemoryFiles
  getter searches = 0

  def all_paths : Array(String)
    @searches += 1
    super
  end
end

private class LostFiles < Flow::MemoryFiles
  def all_paths : Array(String)
    super << "lib/dep/src/lost.cr"
  end
end

private def on_disk(files : Hash(String, String), links = Hash(String, String).new, & : String ->) : Nil
  root = File.join(File.realpath(Dir.tempdir), "ameba-security-#{Random::Secure.hex(8)}")
  files.each do |path, text|
    Dir.mkdir_p(File.dirname(File.join(root, path)))
    File.write(File.join(root, path), text)
  end
  links.each do |path, target|
    Dir.mkdir_p(File.dirname(File.join(root, path)))
    File.symlink(target, File.join(root, path))
  end
  File.write(File.join(root, "app/shard.yml"), "name: app")
  yield File.join(root, "app")
ensure
  FileUtils.rm_rf(root) if root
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

      it "looks for other files only for a name that the project declares" do
        counted = CountedFiles.new({"shard.yml" => "", "src/a.cr" => "def run(x)\n  stop(x)\nend"})
        project = Project.new("app", counted)
        project.declarations("stop")
        counted.searches.should eq 0
        project.declarations("run")
        counted.searches.should eq 1
      end

      it "gives nothing when a file cannot be read" do
        Project.new("app", LostFiles.new(files.merge({"shard.yml" => ""}))).declarations("run").methods.should be_empty
      end

      it "gives nothing without a shard.yml" do
        Project.new("app", files).declarations("run").methods.should be_empty
        Project.new("app", files.merge({"shard.yml" => ""})).declarations("run").methods.should_not be_empty
      end

      it "gives nothing when a type of the project takes any name" do
        any = "class D\n  macro method_missing(call)\n    1\n  end\nend"
        project_of(files.merge({"src/d.cr" => any})).declarations("run").methods.should be_empty
        project_of(files.merge({"src/d.cr" => "macro included\n  #{any}\nend"})).declarations("run").methods.should be_empty
        project_of(files.merge({"lib/dep/src/dep.cr" => any})).declarations("run").methods.should_not be_empty
        project_of(files.merge({"src/d.cr" => "# macro method_missing(call)\ndef method_missing\nend"})).declarations("run").methods.should_not be_empty
      end

      it "gives nothing when a file requires one outside of the root" do
        {
          "src/main.cr"        => "require \"../../shared/models\"",
          "src/web/main.cr"    => "require \"json\"\n  require \"./../../../shared/*\"",
          "main.cr"            => "require \"../shared/models\"",
          "lib/dep/src/dep.cr" => "require \"../../../../shared/models\"",
        }.each do |path, code|
          project_of(files.merge({path => code})).declarations("run").methods.should be_empty
        end
      end

      it "allows a require of a file below the root" do
        {
          "src/main.cr"     => "require \"../config/routes\"\n# require \"../../shared/models\"\nBASE = \"../../shared\"",
          "src/web/main.cr" => "require \"../../config/routes\"\nrequire \"kit/../../../shared\"",
          "main.cr"         => "require \"./src/../config/routes\"",
        }.each do |path, code|
          project_of(files.merge({path => code})).declarations("run").methods.should_not be_empty
        end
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
        links = {"app/lib/dep" => "../../dep", "dep/src/app" => "../../app"}
        on_disk({"dep/src/dep.cr" => "def fetch_all\nend", "app/lib/own.cr" => ""}, links) do |root|
          files = DiskFiles.new(root)
          files.library_paths.sort!.should eq %w[lib/dep/src/dep.cr lib/own.cr]
          Project.new(root, files).dependency_name?("fetch_all").should be_true
        end
      end

      it "finds the files that a build can use, also in hidden folders and behind links" do
        texts = {
          "app/src/a.cr" => "", "app/src/a.txt" => "", "app/.gen/b.cr" => "", "app/lib/own.cr" => "", "app/lib/dep/src/dep.cr" => "",
          "app/.git/c.cr" => "", "app/spec/d.cr" => "", "app/src/spec/d.cr" => "", "shared/e.cr" => "", "deep/f.cr" => "", "below/g.cr" => "", "single.cr" => "",
        }
        links = {
          "app/src/shared" => "../../shared", "shared/below" => "../below", "app/lib/dep/deep" => "../../../deep", "app/lib/dep/lib" => "..",
          "shared/app" => "../app", "app/src/single.cr" => "../../single.cr", "app/src/none.cr" => "none",
          "app/src/null.cr" => "/dev/null",
        }
        on_disk(texts, links) do |root|
          found = DiskFiles.new(root).all_paths
          found.map { |path| File.basename(path) }.sort!.should eq %w[a.cr b.cr d.cr dep.cr e.cr f.cr g.cr own.cr single.cr]
          found.should contain("src/shared/e.cr")
          found.should contain("src/spec/d.cr")
          DiskFiles.new(root).paths.sort!.should eq %w[spec/d.cr src/a.cr src/spec/d.cr]
        end
      end

      it "reads a folder with specs only when a link leads to it" do
        on_disk({"app/spec/a.cr" => ""}, {"app/src/a" => "../spec"}) do |root|
          DiskFiles.new(root).all_paths.should eq %w[src/a/a.cr]
        end
      end

      it "gives nothing for a name that a file behind a link declares too" do
        texts = {"app/src/a.cr" => "class A\n  property pinned : Bool\n  property page : Int32\nend", "shared/b.cr" => "class B\n  property pinned : String\nend"}
        on_disk(texts, {"app/src/shared" => "../../shared"}) do |root|
          project = Project.new(root, DiskFiles.new(root))
          project.declarations("pinned").member_types.should be_empty
          project.declarations("page").member_types.map(&.to_s).should eq %w[Int32]
        end
      end

      it "gives nothing when a file or a folder cannot be read" do
        page = "class A\n  property page : Int32\nend"
        on_disk({"app/src/a.cr" => page, "app/src/b.cr" => "", "app/lib/dep/src/dep.cr" => ""}, {"app/src/none.cr" => "none"}) do |root|
          types = -> { Project.new(root, DiskFiles.new(root)).declarations("page").member_types.map(&.to_s) }
          types.call.should eq %w[Int32]
          %w[src/b.cr lib/dep/src/dep.cr lib/dep/src lib].each do |path|
            mode = File.info(File.join(root, path)).permissions
            File.chmod(File.join(root, path), 0)
            types.call.should be_empty unless File::Info.readable?(File.join(root, path))
            File.chmod(File.join(root, path), mode)
          end
        end
      end

      it "gives nothing with a link that leads to itself" do
        on_disk({"app/src/a.cr" => "class A\n  property page : Int32\nend"}, {"app/src/b" => "b"}) do |root|
          Project.new(root, DiskFiles.new(root)).declarations("page").member_types.should be_empty
        end
      end

      it "has no dependencies without a folder for them" do
        DiskFiles.new(File.tempname).library_paths.should be_empty
      end
    end
  end
end
