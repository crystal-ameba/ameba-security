require "../../spec_helper"

private SINK = Flow::HelperIndex::Sink.new do |node, scope|
  guarded = !scope.find_variable("guard").nil?
  dangerous = node.is_a?(Crystal::Call) && node.name == "danger" && !guarded ? node.args.first? : nil
  [dangerous].compact
end

private def shared_for(files : Hash(String, String), sanitizers : Array(String) = Array(String).new) : Flow::SharedHelpers
  Flow::SharedHelpers.new(project_of(files), Flow::CallPatternSet.new(sanitizers), &SINK)
end

private def reaches(
  code : String,
  call_code : String,
  files : Hash(String, String) = Hash(String, String).new,
  sanitizers : Array(String) = Array(String).new,
  path : String = "src/main.cr",
) : Array(Flow::HelperReach)
  patterns = Flow::CallPatternSet.new(sanitizers)
  index = Flow::HelperIndex.new(Crystal::Parser.parse(code), patterns, path, shared_for(files, sanitizers), &SINK)
  index.reaches(Crystal::Parser.parse(call_code).as(Crystal::Call))
end

private def argument(
  code : String,
  call_code : String,
  files : Hash(String, String) = Hash(String, String).new,
  sanitizers : Array(String) = Array(String).new,
  path : String = "src/main.cr",
) : String?
  reaches(code, call_code, files, sanitizers, path).first?.try(&.argument.to_s)
end

private def found(code : String, call_code : String, files : Hash(String, String) = Hash(String, String).new) : Flow::HelperReach
  reaches(code, call_code, files).first? || raise "no method found for #{call_code}"
end

private def chain(length : Int32) : Hash(String, String)
  files = Hash(String, String).new
  (1...length).each { |number| files["src/m#{number}.cr"] = "def m#{number}(x)\n  m#{number + 1}(x)\nend" }
  files["src/m#{length}.cr"] = "def m#{length}(x)\n  danger(x)\nend"
  files
end

module Ameba::Security::Flow
  describe HelperIndex do
    describe "what is returned" do
      it "names the method, the file and the line of the dangerous node" do
        files = {"src/users.cr" => "module Users\n  def self.find_by_name(name)\n    x = 1\n    danger(name)\n  end\nend"}
        result = found("", "Users.find_by_name(arg)", files)
        result.argument.to_s.should eq "arg"
        result.method_name.should eq "find_by_name"
        result.path.should eq "src/users.cr"
        result.line.should eq 4
        result.through.should eq "(through `find_by_name`, src/users.cr:4)"
      end

      it "gives the path of the source for a method in the same file" do
        found("def run(a)\n  danger(a)\nend", "run(1)").through.should eq "(through `run`, src/main.cr:2)"
      end

      it "gives one entry for each dangerous parameter" do
        code = "def run(a, b)\n  danger(a)\n  danger(b)\nend"
        reaches(code, "run(1, 2)").map { |result| {result.argument.to_s, result.line} }.should eq [{"1", 2}, {"2", 3}]
      end

      it "gives the argument at the position of the parameter" do
        argument("def run(a, cmd)\n  danger(cmd)\nend", "run(1, 2)").should eq "2"
      end

      it "gives nothing for a method that is not dangerous" do
        argument("def run(cmd)\n  danger(\"ls\")\nend", "run(1)").should be_nil
      end
    end

    describe "arguments" do
      it "supports named arguments" do
        argument("def run(a, cmd)\n  danger(cmd)\nend", "run(a: 1, cmd: 2)").should eq "2"
      end

      it "supports external names of named arguments" do
        argument("def run(a, with cmd)\n  danger(cmd)\nend", "run(a: 1, with: 2)").should eq "2"
      end

      it "does not map arguments onto parameters after a splat" do
        code = "def run(*items, cmd)\n  danger(cmd)\nend"
        argument(code, "run(1, 2)").should be_nil
        argument(code, "run(1, cmd: 2)").should eq "2"
      end

      it "maps arguments in front of a splat" do
        argument("def run(cmd, *items)\n  danger(cmd)\nend", "run(1, 2, 3)").should eq "1"
      end

      it "ignores a parameter that the call does not pass" do
        argument("def run(a, cmd)\n  danger(cmd)\nend", "run(1)").should be_nil
      end
    end

    describe "a dangerous node that the rule says is guarded" do
      it "gives no entry" do
        argument("def run(cmd)\n  guard = true\n  danger(cmd)\nend", "run(1)").should be_nil
        argument("def run(cmd)\n  danger(cmd)\nend", "run(1)").should eq "1"
      end

      it "gives no entry in another file" do
        files = {"src/a.cr" => "def run(cmd)\n  guard = true\n  danger(cmd)\nend"}
        argument("", "run(1)", files).should be_nil
      end
    end

    describe "calls without a receiver (case 1)" do
      files = {"src/helpers.cr" => "def remove(name)\n  danger(name)\nend"}

      it "finds a top-level method of another file" do
        result = found("", "remove(1)", files)
        result.argument.to_s.should eq "1"
        result.path.should eq "src/helpers.cr"
      end

      it "finds a top-level method of another file through self" do
        argument("", "self.remove(1)", files).should eq "1"
      end

      it "finds a method of the same file, also inside a type" do
        argument("class A\n  def remove(name)\n    danger(name)\n  end\nend", "remove(1)").should eq "1"
      end

      it "does not find a method that another file holds inside a type" do
        other = {"src/a.cr" => "class A\n  def remove(name)\n    danger(name)\n  end\nend"}
        argument("", "remove(1)", other).should be_nil
      end

      it "does not find a method with another name" do
        argument("", "other(1)", files).should be_nil
      end
    end

    describe "calls on a constant (case 2)" do
      files = {"src/storage.cr" => "module App\n  class Storage\n    def self.remove(name)\n      danger(name)\n    end\n\n    def drop(name)\n      danger(name)\n    end\n  end\nend"}

      it "finds a class method by the name of the type" do
        argument("", "Storage.remove(1)", files).should eq "1"
      end

      it "finds a class method by a longer path" do
        argument("", "App::Storage.remove(1)", files).should eq "1"
        argument("", "::App::Storage.remove(1)", files).should eq "1"
      end

      it "finds a class method of the same file" do
        argument("class Store\n  def self.remove(name)\n    danger(name)\n  end\nend", "Store.remove(1)").should eq "1"
      end

      it "finds a method of a type with a nested name" do
        other = {"src/a.cr" => "class A::B\n  def self.go(x)\n    danger(x)\n  end\nend"}
        argument("", "B.go(1)", other).should eq "1"
        argument("", "A::B.go(1)", other).should eq "1"
      end

      it "does not find a class method of another type" do
        argument("", "Other.remove(1)", files).should be_nil
        argument("", "Storage2.remove(1)", files).should be_nil
      end

      it "does not match a path that is longer than the type name" do
        argument("", "Outer::App::Storage.remove(1)", files).should be_nil
      end

      it "does not find an instance method" do
        argument("", "Storage.drop(1)", files).should be_nil
      end

      it "matches none when two types match" do
        both = files.merge({"src/other.cr" => "module Other\n  class Storage\n    def self.remove(name)\n      danger(name)\n    end\n  end\nend"})
        argument("", "Storage.remove(1)", both).should be_nil
        argument("", "App::Storage.remove(1)", both).should eq "1"
        argument("", "Other::Storage.remove(1)", both).should eq "1"
      end

      it "matches overloads of one type" do
        twice = {"src/a.cr" => "class A\n  def self.go(x)\n    danger(x)\n  end\n  def self.go(x, y)\n    danger(y)\n  end\nend"}
        reaches("", "A.go(1, 2)", twice).map(&.argument.to_s).should eq %w[1 2]
      end
    end

    describe "class methods written in other forms" do
      it "treats the methods of a module that extends itself as class methods" do
        files = {"src/users.cr" => "module Users\n  extend self\n\n  def find_user(name)\n    danger(name)\n  end\nend"}
        argument("", "Users.find_user(1)", files).should eq "1"
        argument("", "find_user(1)", files).should be_nil
        argument("", "repo.find_user(1)", files).should eq "1"
      end

      it "treats the methods of a class that extends itself as class methods" do
        files = {"src/users.cr" => "class App::Users\n  extend self\n  def find(name)\n    danger(name)\n  end\nend"}
        argument("", "App::Users.find(1)", files).should eq "1"
      end

      it "does not do so without extend self" do
        files = {"src/users.cr" => "module Users\n  def find(name)\n    danger(name)\n  end\nend"}
        argument("", "Users.find(1)", files).should be_nil
      end

      it "does not take extend self of another type" do
        files = {"src/users.cr" => "module Users\n  extend self\nend\nmodule Other\n  def find(name)\n    danger(name)\n  end\nend"}
        argument("", "Other.find(1)", files).should be_nil
      end

      it "matches a method written with the name of its type" do
        files = {"src/users.cr" => "module App\n  module Users\n    def Users.find(name)\n      danger(name)\n    end\n    def App::Users.drop(name)\n      danger(name)\n    end\n  end\nend"}
        argument("", "Users.find(1)", files).should eq "1"
        argument("", "App::Users.drop(1)", files).should eq "1"
      end

      it "does not match a method written with the name of another type" do
        files = {"src/users.cr" => "module Users\n  def Other.find(name)\n    danger(name)\n  end\nend"}
        argument("", "Users.find(1)", files).should be_nil
        argument("", "Other.find(1)", files).should be_nil
      end
    end

    describe "calls on another receiver (case 3)" do
      files = {"src/manager.cr" => "class Manager\n  def drop_image(name)\n    danger(name)\n  end\nend"}

      it "finds the only method with this name" do
        argument("", "manager.drop_image(1)", files).should eq "1"
        argument("", "@manager.drop_image(1)", files).should eq "1"
        argument("", "a.b.drop_image(1)", files).should eq "1"
      end

      it "finds the only method when it is in the file under test" do
        argument(files["src/manager.cr"], "manager.drop_image(1)").should eq "1"
      end

      it "does not match a name that the project defines twice" do
        twice = files.merge({"src/other.cr" => "class Other\n  def drop_image(x)\n  end\nend"})
        argument("", "manager.drop_image(1)", twice).should be_nil
      end

      it "does not match a name that the file under test defines as well" do
        argument("def drop_image(x)\nend", "manager.drop_image(1)", files.merge({"src/own.cr" => ""}), path: "src/own.cr").should be_nil
      end

      it "does not match a name of the standard library" do
        std = {"src/manager.cr" => "class Manager\n  def delete(name)\n    danger(name)\n  end\nend"}
        argument("", "manager.delete(1)", std).should be_nil
      end

      it "does not match a name that a dependency defines" do
        dependency = files.merge({"lib/dep/src/dep.cr" => "class Dep\n  def drop_image(x)\n  end\nend"})
        argument("", "manager.drop_image(1)", dependency).should be_nil
      end

      it "needs an argument for the parameter in question" do
        two = {"src/manager.cr" => "class Manager\n  def drop_image(label, name)\n    danger(name)\n  end\nend"}
        argument("", "manager.drop_image(1)", two).should be_nil
        argument("", "manager.drop_image(1, 2)", two).should eq "2"
      end

      it "does not match a method that is not dangerous" do
        safe = {"src/manager.cr" => "class Manager\n  def drop_image(name)\n    danger(\"x\")\n  end\nend"}
        argument("", "manager.drop_image(1)", safe).should be_nil
      end

      it "does not match a call with no receiver to an instance method of a type elsewhere" do
        argument("", "drop_image(1)", files).should be_nil
      end
    end

    describe "more than one step" do
      it "follows a second method" do
        files = {"src/outer.cr" => "def outer(x)\n  inner(x)\nend", "src/inner.cr" => "def inner(c)\n  danger(c)\nend"}
        result = found("", "outer(1)", files)
        result.argument.to_s.should eq "1"
        result.method_name.should eq "outer"
        result.path.should eq "src/inner.cr"
        result.line.should eq 2
        result.depth.should eq 2
      end

      it "follows a third method" do
        result = found("", "m1(1)", chain(3))
        result.method_name.should eq "m1"
        result.path.should eq "src/m3.cr"
        result.depth.should eq 3
      end

      it "does not follow a fourth method" do
        files = chain(4)
        argument("", "m1(1)", files).should be_nil
        argument("", "m2(1)", files).should eq "1"
      end

      it "follows methods of the file under test" do
        code = "def outer(x)\n  inner(x)\nend\ndef inner(c)\n  danger(c)\nend"
        found(code, "outer(1)").path.should eq "src/main.cr"
        argument(code, "outer(1)").should eq "1"
      end

      it "follows a method of the file under test into another file" do
        files = {"src/inner.cr" => "def inner(c)\n  danger(c)\nend"}
        found("def outer(x)\n  inner(x)\nend", "outer(1)", files).path.should eq "src/inner.cr"
      end

      it "follows the three cases between the steps" do
        files = {
          "src/a.cr" => "def start(x)\n  Users.find(x)\nend",
          "src/b.cr" => "module Users\n  def self.find(y)\n    repo.drop_row(y)\n  end\nend",
          "src/c.cr" => "class Repo\n  def drop_row(z)\n    danger(z)\n  end\nend",
        }
        found("", "start(1)", files).path.should eq "src/c.cr"
      end

      it "follows a value that was changed on the way" do
        files = {"src/a.cr" => "def outer(x)\n  inner(\"id = \#{x}\")\nend", "src/b.cr" => "def inner(c)\n  danger(c)\nend"}
        argument("", "outer(1)", files).should eq "1"
      end

      it "follows only the parameter that is passed on" do
        files = {"src/a.cr" => "def outer(x, y)\n  inner(y)\nend", "src/b.cr" => "def inner(c)\n  danger(c)\nend"}
        argument("", "outer(1)", files).should be_nil
        argument("", "outer(1, 2)", files).should eq "2"
      end

      it "stops at a sanitizer between the steps" do
        files = {"src/a.cr" => "def outer(x)\n  inner(clean(x))\nend", "src/b.cr" => "def inner(c)\n  danger(c)\nend"}
        argument("", "outer(1)", files, %w[clean]).should be_nil
        argument("", "outer(1)", files).should be_nil
      end

      it "stops at a value that does not come from the parameter" do
        files = {"src/a.cr" => "def outer(x)\n  inner(\"fixed\")\nend", "src/b.cr" => "def inner(c)\n  danger(c)\nend"}
        argument("", "outer(1)", files).should be_nil
      end

      it "prefers the shortest way" do
        files = {
          "src/a.cr" => "def outer(x)\n  inner(x)\n  danger(x)\nend",
          "src/b.cr" => "def inner(c)\n  danger(c)\nend",
        }
        found("", "outer(1)", files).depth.should eq 1
      end

      it "ends for a method that calls itself" do
        argument("", "run(1)", {"src/a.cr" => "def run(x)\n  run(x)\nend"}).should be_nil
        argument("", "run(1)", {"src/a.cr" => "def run(x)\n  run(x)\n  danger(x)\nend"}).should eq "1"
      end

      it "ends for methods that call each other" do
        files = {"src/a.cr" => "def one(x)\n  two(x)\nend", "src/b.cr" => "def two(y)\n  one(y)\nend"}
        argument("", "one(1)", files).should be_nil
        argument("one(1)", "one(1)", files).should be_nil
      end

      it "finds the dangerous node of methods that call each other" do
        files = {"src/a.cr" => "def one(x)\n  two(x)\nend", "src/b.cr" => "def two(y)\n  one(y)\n  danger(y)\nend"}
        found("", "one(1)", files).depth.should eq 2
        found("", "two(1)", files).depth.should eq 1
      end

      it "ends for methods that call each other in the file under test" do
        code = "def one(x)\n  two(x)\nend\ndef two(y)\n  one(y)\nend"
        argument(code, "one(1)").should be_nil
      end

      it "ends for a long cycle" do
        files = {"src/a.cr" => "def a(x)\n  b(x)\nend", "src/b.cr" => "def b(x)\n  c(x)\nend", "src/c.cr" => "def c(x)\n  d(x)\nend", "src/d.cr" => "def d(x)\n  a(x)\nend"}
        argument("", "a(1)", files).should be_nil
      end
    end

    describe "the file under test" do
      it "is taken from the source and not from the project table" do
        files = {"src/main.cr" => "def run(cmd)\n  danger(\"fixed\")\nend"}
        argument("def run(cmd)\n  danger(cmd)\nend", "run(1)", files).should eq "1"
      end

      it "hides the version of the project table" do
        files = {"src/main.cr" => "def run(cmd)\n  danger(cmd)\nend"}
        argument("def run(cmd)\n  danger(\"fixed\")\nend", "run(1)", files).should be_nil
      end

      it "does not need to be part of the project table" do
        argument("def run(cmd)\n  danger(cmd)\nend", "run(1)", path: "src/new.cr").should eq "1"
      end

      it "builds its part only once per index" do
        index = HelperIndex.new(Crystal::Parser.parse("def run(cmd)\n  danger(cmd)\nend"), &SINK)
        call = Crystal::Parser.parse("run(1)").as(Crystal::Call)
        index.reaches(call).size.should eq 1
        index.reaches(call).size.should eq 1
      end
    end

    describe "the shared part" do
      it "is built once and reused by every index" do
        shared = shared_for({"src/a.cr" => "def run(x)\n  danger(x)\nend"})
        shared.table.should be(shared.table)
        call = Crystal::Parser.parse("run(1)").as(Crystal::Call)
        2.times do
          HelperIndex.new(Crystal::Parser.parse(""), CallPatternSet.new, "src/x.cr", shared, &SINK).reaches(call).size.should eq 1
        end
      end

      it "survives files that do not parse" do
        files = {"src/broken.cr" => "def run(\n", "src/a.cr" => "def go(x)\n  danger(x)\nend"}
        argument("", "go(1)", files).should eq "1"
      end

      it "can be read from several fibers" do
        shared = shared_for({"src/a.cr" => "def run(x)\n  danger(x)\nend"})
        done = Channel(Int32).new
        8.times do
          spawn do
            index = HelperIndex.new(Crystal::Parser.parse(""), CallPatternSet.new, "src/x.cr", shared, &SINK)
            done.send(index.reaches(Crystal::Parser.parse("run(1)").as(Crystal::Call)).size)
          end
        end
        Array.new(8) { done.receive }.should eq Array.new(8, 1)
      end
    end

    describe "a narrowed project table" do
      files = {
        "src/chain_a.cr"   => "def a1(x)\n  a2(x)\nend",
        "src/chain_b.cr"   => "def a2(x)\n  a3(x)\nend",
        "src/chain_c.cr"   => "def a3(x)\n  danger(x)\nend",
        "src/chain_d.cr"   => "def a0(x)\n  a1(x)\nend",
        "src/types_a.cr"   => "module Left\n  class Store\n    def self.drop(n)\n      danger(n)\n    end\n  end\nend",
        "src/types_b.cr"   => "module Right\n  class Store\n    def self.drop(n)\n      n.size\n    end\n  end\nend",
        "src/over.cr"      => "def over(a)\n  danger(a)\nend\ndef over(a, b)\n  danger(b)\nend",
        "src/setter.cr"    => "class Box\n  def label=(value)\n    danger(value)\n  end\nend",
        "src/op.cr"        => "class Cell\n  def <<(value)\n    danger(value)\n  end\nend",
        "src/module.cr"    => "module Users\n  extend self\n  def find_user(name)\n    danger(name)\n  end\nend",
        "src/unrelated.cr" => "def other(x)\n  x.to_s\nend\nclass Unrelated\n  def run(y)\n    y\n  end\nend",
        "src/viaset.cr"    => "def relay(v)\n  Box.new.label = v\nend",
      }
      calls = [
        "a0(1)", "a1(1)", "a2(1)", "a3(1)", "Store.drop(1)", "Left::Store.drop(1)", "Right::Store.drop(1)", "over(1)", "over(1, 2)",
        "box.label = 1", "cell << 1", "Users.find_user(1)", "repo.find_user(1)", "relay(1)", "other(1)", "unrelated.run(1)",
      ]

      danger_node = ->(node : Crystal::ASTNode) { node.is_a?(Crystal::Call) && node.name == "danger" }

      narrowed = ->(hinted : Bool, tested : Bool) do
        options = HelperOptions.new(hint: hinted ? /danger/ : nil, node_test: tested ? danger_node : nil)
        shared = SharedHelpers.new(project_of(files), CallPatternSet.new, options, &SINK)
        calls.map do |code|
          index = HelperIndex.new(Crystal::Parser.parse(""), CallPatternSet.new, "src/x.cr", shared, options, "", &SINK)
          index.reaches(Crystal::Parser.parse(code).as(Crystal::Call)).map { |reach| {reach.argument.to_s, reach.method_name, reach.path, reach.line, reach.depth} }
        end
      end

      it "answers like the full table for every call" do
        full = narrowed.call(false, false)
        narrowed.call(true, false).should eq full
        narrowed.call(false, true).should eq full
        narrowed.call(true, true).should eq full
      end

      it "finds the chain and the types" do
        answers = narrowed.call(true, true)
        answers[0].should be_empty
        answers[1].should_not be_empty
        answers[4].should be_empty
        answers[5].should_not be_empty
      end

      it "gives an empty index to a file that matches nothing" do
        options = HelperOptions.new(hint: /danger/)
        shared = SharedHelpers.new(project_of(files), CallPatternSet.new, options, &SINK)
        code = "def run(v)\n  unrelated_call(v)\nend"
        index = HelperIndex.new(Crystal::Parser.parse(code), CallPatternSet.new, "src/x.cr", shared, options, code, &SINK)
        index.reaches(Crystal::Parser.parse("run(1)").as(Crystal::Call)).should be_empty
      end

      it "gives an empty index to a file that matches the hint but holds no candidate node" do
        options = HelperOptions.new(hint: /danger/, node_test: danger_node)
        shared = SharedHelpers.new(project_of(files), CallPatternSet.new, options, &SINK)
        code = "def run(v)\n  label = \"danger\"\n  other_call(v, label)\nend"
        index = HelperIndex.new(Crystal::Parser.parse(code), CallPatternSet.new, "src/x.cr", shared, options, code, &SINK)
        index.reaches(Crystal::Parser.parse("run(1)").as(Crystal::Call)).should be_empty
      end

      it "does not scan a project file that matches the hint but holds no candidate node" do
        project = project_of(files.merge({"src/prose.cr" => "def prose(v)\n  label = \"danger\"\n  danger_free(v)\nend"}))
        options = HelperOptions.new(hint: /danger/, node_test: danger_node)
        shared = SharedHelpers.new(project, CallPatternSet.new, options, &SINK)
        index = HelperIndex.new(Crystal::Parser.parse(""), CallPatternSet.new, "src/x.cr", shared, options, "", &SINK)
        index.reaches(Crystal::Parser.parse("prose(1)").as(Crystal::Call)).should be_empty
      end

      it "does not raise on a string that is not valid UTF-8" do
        broken = "def run(v)\n  \"danger \#{v} \\xFF\"\nend"
        options = HelperOptions.new(hint: /danger/, node_test: ->(node : Crystal::ASTNode) { node.is_a?(Crystal::StringLiteral) && node.value.matches?(/x/) })
        shared = SharedHelpers.new(project_of(files.merge({"src/broken.cr" => broken})), CallPatternSet.new, options, &SINK)
        shared.table.named("run").size.should eq 1
        index = HelperIndex.new(Crystal::Parser.parse(broken), CallPatternSet.new, "src/x.cr", shared, options, broken, &SINK)
        index.reaches(Crystal::Parser.parse("run(1)").as(Crystal::Call)).should be_empty
      end

      it "keeps the index of a file that mentions a dangerous method" do
        options = HelperOptions.new(hint: /danger/)
        shared = SharedHelpers.new(project_of(files), CallPatternSet.new, options, &SINK)
        code = "def run(v)\n  a3(v)\nend"
        index = HelperIndex.new(Crystal::Parser.parse(code), CallPatternSet.new, "src/x.cr", shared, options, code, &SINK)
        index.reaches(Crystal::Parser.parse("run(1)").as(Crystal::Call)).size.should eq 1
      end

      it "keeps the index of a file that matches the hint" do
        options = HelperOptions.new(hint: /danger/)
        shared = SharedHelpers.new(project_of(files), CallPatternSet.new, options, &SINK)
        code = "def run(v)\n  danger(v)\nend"
        index = HelperIndex.new(Crystal::Parser.parse(code), CallPatternSet.new, "src/x.cr", shared, options, code, &SINK)
        index.reaches(Crystal::Parser.parse("run(1)").as(Crystal::Call)).size.should eq 1
      end
    end
  end
end
