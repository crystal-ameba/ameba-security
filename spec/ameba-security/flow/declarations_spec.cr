require "../../spec_helper"

private def lookup(files : Hash(String, String), code : String = "", path : String = "src/main.cr") : {Flow::Declarations, Crystal::ASTNode}
  ast = Crystal::Parser.parse(code)
  {Flow::Declarations.new(ast, path) { project_of(files) }, ast}
end

private def on_disk(files : Hash(String, String), path : String) : Flow::Declarations
  Flow::Declarations.new(Crystal::Parser.parse(files[path]), path, files[path]) { project_of(files) }
end

private def types(files : Hash(String, String), name : String, code : String = "") : Array(String)
  lookup(files, code)[0].member_types(name).map(&.to_s)
end

# The bodies of the methods that count for the last `call_name` call in the code.
private def bodies(files : Hash(String, String), code : String, call_name : String, path : String = "src/main.cr") : Array(String)
  declarations, ast = lookup(files, code, path)
  found = Array(String).new
  Flow::Visitor.new(ast, declarations: declarations) do |node, frame|
    found = frame.declarations.methods(node, frame).map(&.definition.body.to_s) if node.is_a?(Crystal::Call) && node.name == call_name
  end
  found
end

module Ameba::Security::Flow
  describe Declarations do
    it "answers nothing without a project" do
      empty = Declarations.empty
      call = Crystal::Parser.parse("known_name?(1)").as(Crystal::Call)
      empty.member_types("pinned").should be_empty
      empty.methods(call, Frame.new(call)).should be_empty
      frame_at_sink("sink(1)").declarations.member_types("pinned").should be_empty
    end

    it "does not ask for the project before the first question" do
      asked = 0
      declarations = Declarations.new(Crystal::Nop.new) do
        asked += 1
        project_of({"src/a.cr" => "def a\nend"})
      end
      declarations.member_types("params")
      declarations.member_types("size")
      asked.should eq 0
      2.times { declarations.member_types("pinned") }
      asked.should eq 1
    end

    it "is reached from a method, a block and a class" do
      files = {"src/a.cr" => "def known_name?(x)\n  1\nend"}
      ["known_name?(1)", "def run\n  [1].each { known_name?(1) }\nend", "class A\n  def run\n    known_name?(1)\n  end\nend"].each do |code|
        bodies(files, code, "known_name?").should eq %w[1]
      end
    end

    describe "#methods without a receiver" do
      it "finds a method of the same file" do
        bodies({"src/a.cr" => ""}, "def known_name?(x)\n  1\nend\nknown_name?(2)", "known_name?").should eq %w[1]
      end

      it "finds a top-level method of another file" do
        bodies({"src/a.cr" => "def known_name?(x)\n  1\nend"}, "self.known_name?(2)", "known_name?").should eq %w[1]
      end

      it "finds a method of the same type in another file" do
        files = {"src/a.cr" => "class Users::Show\n  def known_name?(x)\n    1\n  end\nend"}
        bodies(files, "class Users::Show\n  def run\n    known_name?(2)\n  end\nend", "known_name?").should eq %w[1]
      end

      it "does not find a method that another file holds in another type" do
        files = {"src/a.cr" => "class Other\n  def known_name?(x)\n    1\n  end\nend"}
        bodies(files, "class Show\n  def run\n    known_name?(2)\n  end\nend", "known_name?").should be_empty
        bodies(files, "known_name?(2)", "known_name?").should be_empty
      end

      it "does not find a method of another type in the same file" do
        other = "class Other\n  def known_name?(x)\n    1\n  end\nend\n"
        bodies({"src/a.cr" => ""}, other + "class Show < Page\n  def run\n    known_name?(2)\n  end\nend", "known_name?").should be_empty
        bodies({"src/a.cr" => ""}, other + "known_name?(2)", "known_name?").should be_empty
      end

      it "finds nothing when an accessor or an argument of a macro has the name" do
        files = {"src/a.cr" => "def stored_name(x = 1)\n  1\nend"}
        ["property stored_name : String", "text_reader stored_name", "text_reader :stored_name", "{% for name in %w[stored_name] %}\n    def {{ name.id }}(x)\n    end\n  {% end %}"].each do |member|
          ["stored_name", "stored_name(0)"].each do |code|
            bodies(files, code, "stored_name").should eq %w[1]
            bodies(files.merge({"src/b.cr" => "class Form < Page\n  #{member}\nend"}), code, "stored_name").should be_empty
          end
        end
      end

      it "tells a method of the type from one of its objects" do
        type = ->(definition : String, scope : String) { "class Show < Page\n  def #{definition}(x)\n    1\n  end\n  def #{scope}\n    known_name?(2)\n  end\nend" }
        bodies({"src/a.cr" => ""}, type.call("self.known_name?", "self.run"), "known_name?").should eq %w[1]
        bodies({"src/a.cr" => ""}, type.call("self.known_name?", "run"), "known_name?").should be_empty
      end

      it "gives overloads, redefinitions and the methods of other types as well" do
        files = {
          "src/a.cr" => "def known_name?(x : String)\n  1\nend\ndef known_name?(x : Int32)\n  2\nend",
          "src/b.cr" => "def known_name?(x)\n  3\nend",
          "src/c.cr" => "class Child < Main\n  def known_name?(x)\n    4\n  end\nend",
        }
        bodies(files, "known_name?(0)", "known_name?").sort!.should eq %w[1 2 3 4]
      end

      it "needs a method that can take the arguments" do
        files = {
          "src/a.cr" => "def known_name?(x)\n  1\nend",
          "src/b.cr" => "class List\n  def known_name?(x, y = 1)\n    2\n  end\n  def known_name?(*x)\n    3\n  end\n  abstract def known_names?(x)\nend",
        }
        bodies(files, "known_name?(0)", "known_name?").should eq %w[1 2 3]
        bodies(files, "known_name?(*list)", "known_name?").should eq %w[1 2 3]
        bodies(files, "known_name?(0, 1)", "known_name?").should be_empty
        bodies(files, "class List\n  def run\n    known_name?(0, 1, z: 2)\n  end\nend", "known_name?").should eq %w[1 2 3]
        bodies(files, "class List\n  def run\n    known_names?(0)\n  end\nend", "known_names?").should be_empty
      end

      it "takes the file under test from the source" do
        files = {"src/main.cr" => "def known_name?(x)\n  1\nend"}
        bodies(files, "def known_name?(x)\n  2\nend\nknown_name?(0)", "known_name?").should eq %w[2]
        bodies(files, "known_name?(0)", "known_name?").should be_empty
      end

      it "finds the methods of a file that is the same on disk" do
        files = {"src/main.cr" => "def known_name?(x)\n  1\nend\nknown_name?(2)"}
        declarations = on_disk(files, "src/main.cr")
        call = Crystal::Parser.parse("known_name?(2)").as(Crystal::Call)
        declarations.methods(call, Frame.new(call)).map(&.definition.body.to_s).should eq %w[1]
      end

      it "shares an answer between the files that are the same on disk" do
        files = {"src/a.cr" => "def known_name?(x)\n  1\nend", "src/b.cr" => "known_name?(0)"}
        project = project_of(files)
        call = Crystal::Parser.parse("known_name?(0)").as(Crystal::Call)
        methods = files.map do |path, text|
          Declarations.new(Crystal::Parser.parse(text), path, text) { project }.methods(call, Frame.new(call)).first.definition
        end
        methods[0].should be(methods[1])
      end

      it "shares an answer with a template" do
        project = project_of({"src/a.cr" => "class A\n  property pinned : Bool\nend"})
        types = ["src/a.ecr", "views/b.ecr"].map do |path|
          Declarations.new(Crystal::Parser.parse("params.pinned"), path, "<%= params.pinned %>") { project }.member_types("pinned")
        end
        types[0].map(&.to_s).should eq %w[Bool]
        types[0].should be(types[1])
      end

      it "finds nothing for a name with very many methods" do
        files = (1..NameDeclarations::MAX_METHODS).to_h { |index| {"src/a#{index}.cr", "class A#{index}\n  def self.known_name?(x)\n    1\n  end\nend"} }
        own = "class A0\n  def known_name?(x)\n    0\n  end\n  def run\n    known_name?(0)\n  end\nend"
        bodies(files.reject("src/a1.cr"), own, "known_name?").size.should eq NameDeclarations::MAX_METHODS
        bodies(files, own, "known_name?").should be_empty
        bodies(files, "A3.known_name?(0)", "known_name?").should_not be_empty
        bodies(files.merge({"src/a0.cr" => own}), "A3.known_name?(0)", "known_name?").should be_empty
      end
    end

    describe "#methods with a constant as the receiver" do
      files = {
        "src/a.cr" => "module App\n  class Vault\n    def self.stored(x)\n      1\n    end\n    def loaded(x)\n      2\n    end\n  end\nend",
        "src/b.cr" => "module Other\n  extend self\n  def stored(x)\n    3\n  end\nend",
      }

      it "gives all methods with the name when that type has one" do
        ["Vault.stored(0)", "App::Vault.stored(0)", "Other.stored(0)", "alias Saved = App::Vault\nSaved.stored(0)"].each do |code|
          bodies(files, code, "stored").should eq %w[1 3]
        end
      end

      it "gives the methods that do not belong to the type or cannot take the arguments as well" do
        others = files.merge({"src/c.cr" => "class Page\n  def stored\n    4\n  end\nend\nenum Level\n  One\n  def self.stored(x)\n    5\n  end\nend"})
        bodies(others, "Vault.stored(0)", "stored").should eq %w[1 3 4 5]
      end

      it "finds nothing for another type, an instance method or two types that match" do
        bodies(files, "Missing.stored(0)", "stored").should be_empty
        bodies(files, "Vault.loaded(0)", "loaded").should be_empty
        bodies(files, "Vault.stored(0, 1)", "stored").should be_empty
        twice = files.merge({"src/c.cr" => "module Admin\n  class Vault\n    def self.stored(x)\n      4\n    end\n  end\nend"})
        bodies(twice, "Vault.stored(0)", "stored").should be_empty
        bodies(twice, "Admin::Vault.stored(0)", "stored").should eq %w[1 3 4]
      end

      it "finds nothing for a type of the standard library" do
        bodies({"src/a.cr" => "class App::File\n  def self.stored(x)\n    1\n  end\nend"}, "File.stored(0)", "stored").should be_empty
      end
    end

    describe "#methods with another receiver" do
      it "finds nothing, because the type of a value is not known" do
        files = {"src/a.cr" => "class Store\n  def stored_name(x)\n    1\n  end\nend"}
        ["store.stored_name(0)", "@a.b.stored_name(0)", "Store.new.stored_name(0)"].each do |code|
          bodies(files, code, "stored_name").should be_empty
        end
      end
    end

    describe "#methods with a name that is not certain" do
      it "finds nothing for a name that a dependency defines" do
        files = {"src/a.cr" => "def known_name?(x)\n  1\nend\nmodule Names\n  def self.known_name?(x)\n    1\n  end\nend"}
        dependency = files.merge({"lib/dep/src/dep.cr" => "class Dep\n  def known_name?(x)\n  end\nend"})
        ["known_name?(0)", "Names.known_name?(0)"].each do |code|
          bodies(files, code, "known_name?").should_not be_empty
          bodies(dependency, code, "known_name?").should be_empty
        end
      end

      it "finds nothing for a method of a dependency, a spec file or no file" do
        bodies({"lib/dep/src/dep.cr" => "def known_name?(x)\nend"}, "known_name?(0)", "known_name?").should be_empty
        bodies({"spec/a_spec.cr" => "def known_name?(x)\nend"}, "known_name?(0)", "known_name?").should be_empty
        bodies({"src/a.cr" => ""}, "known_name?(0)", "known_name?").should be_empty
      end

      it "finds nothing when a macro has the name or defines it" do
        method = "def known_name?(x)\n  1\nend\n"
        bodies({"src/a.cr" => method + "macro known_name?(x)\n  true\nend"}, "known_name?(0)", "known_name?").should be_empty
        bodies({"src/a.cr" => method + "{% if flag?(:fast) %}\n  def known_name?(x)\n    true\n  end\n{% end %}"}, "known_name?(0)", "known_name?").should be_empty
        bodies({"src/a.cr" => method + "macro included\n  def known_name?(x)\n    true\n  end\nend"}, "known_name?(0)", "known_name?").should be_empty
      end

      it "finds nothing when a file with the name does not parse" do
        files = {"src/a.cr" => "def known_name?(x)\n  1\nend", "src/b.cr" => "def known_name?(\n", "src/c.cr" => "def other(\n"}
        bodies(files, "known_name?(0)", "known_name?").should be_empty
        bodies(files.reject("src/b.cr"), "known_name?(0)", "known_name?").should eq %w[1]
      end

      it "finds nothing for an operator" do
        bodies({"src/a.cr" => "class A\n  def ==(other)\n    1\n  end\nend"}, "a == b", "==").should be_empty
      end
    end

    describe "#member_types" do
      it "gives the types of accessors" do
        types({"src/a.cr" => "class A\n  property pinned : Bool\nend"}, "pinned").should eq %w[Bool]
        types({"src/a.cr" => "class A\n  getter pinned : Bool = true\n  getter page : Int32 { 1 }\nend"}, "page").should eq %w[Int32]
        types({"src/a.cr" => "class A\n  class_property pinned : Bool\n  private getter page : Int32\nend"}, "pinned").should eq %w[Bool]
        types({"src/a.cr" => "class A\n  private getter page : Int32\nend"}, "page").should eq %w[Int32]
      end

      it "knows the names of accessors with a mark" do
        files = {"src/a.cr" => "class A\n  getter? pinned : Bool\n  getter! page : Int32\nend"}
        types(files, "pinned?").should eq %w[Bool]
        types(files, "pinned").should be_empty
        types(files, "page").should eq %w[Int32]
        types(files, "page?").should eq %w[Int32]
      end

      it "gives the types of record fields, methods and declarations for other macros" do
        types({"src/a.cr" => "record Page, pinned : Bool, page : Int32 = 1"}, "page").should eq %w[Int32]
        types({"src/a.cr" => "class A\n  def pinned : Bool\n    true\n  end\nend"}, "pinned").should eq %w[Bool]
        types({"src/a.cr" => "class A\n  abstract def pinned(now = true) : Bool\nend"}, "pinned").should eq %w[Bool]
        types({"src/a.cr" => "class A\n  table do\n    column pinned : Bool\n  end\nend"}, "pinned").should eq %w[Bool]
      end

      it "reads the type of an accessor from its variable" do
        types({"src/a.cr" => "class A\n  getter pinned\n  @pinned : Bool = true\nend"}, "pinned").should eq %w[Bool]
        types({"src/a.cr" => "class A\n  class_getter pinned\n  @@pinned : Bool = true\nend"}, "pinned").should eq %w[Bool]
        types({"src/a.cr" => "class A\n  getter pinned\nend\nclass B\n  @pinned : Bool = true\nend"}, "pinned").should be_empty
        types({"src/a.cr" => "class A\n  getter pinned\n  @pinned : String\n  @@pinned : Bool = true\nend"}, "pinned").should eq %w[String]
      end

      it "gives the types of every member with the name" do
        files = {"src/a.cr" => "class A\n  property pinned : Bool\nend", "src/b.cr" => "class B\n  property pinned : String?\nend"}
        types(files, "pinned", "class C\n  def pinned : Int32\n  end\nend").should eq ["Bool", "String | ::Nil", "Int32"]
      end

      it "gives a type once" do
        files = {"src/a.cr" => "class A\n  property pinned : Bool\nend", "src/b.cr" => "class B\n  property pinned : Bool\nend"}
        types(files, "pinned").should eq %w[Bool]
        on_disk(files, "src/a.cr").member_types("pinned").map(&.to_s).should eq %w[Bool]
      end

      it "skips a method that needs an argument and a setter" do
        files = {"src/a.cr" => "class A\n  property pinned : Bool\n  def pinned(x)\n  end\n  def pinned=(x)\n  end\n  setter pinned\nend"}
        types(files, "pinned").should eq %w[Bool]
      end

      it "gives nothing when one member has no type" do
        typed = "class A\n  property pinned : Bool\nend\n"
        [
          "class B\n  property pinned = true\nend",
          "class B\n  getter pinned\nend",
          "class B\n  getter :pinned\nend",
          "class B\n  getter(pinned) { true }\nend",
          "class B\n  def pinned\n  end\nend",
          "record B, pinned",
          "class B\n  field :pinned, String\nend",
          "class B\n  JSON.mapping(pinned: String)\nend",
          "class B\n  mapping({pinned: String})\nend",
          "class B\n  mapping({\"pinned\" => String})\nend",
          "class B\n  text_field pinned\nend",
          "class B\n  text_field pinned, String\nend",
          "class B\n  text_field pinned = \"x\"\nend",
          "class B\n  form do\n    text_field pinned\n  end\nend",
          "class B\n  text_fields [:page, :pinned]\nend",
          "class B\n  text_fields %w[page pinned]\nend",
          "class B\n  text_fields [page, pinned]\nend",
          "class B\n  text_fields({:page, :pinned})\nend",
          "class B\n  get \"/boards/:pinned\" do\n  end\nend",
          "class B\n  {% if flag?(:x) %}\n    property pinned : String\n  {% end %}\nend",
          "class B\n  {% for name in %w[page pinned] %}\n    property {{ name.id }} : String\n  {% end %}\nend",
          "class B\n  {% for name, type in {pinned: String} %}\n    property {{ name }} : {{ type }}\n  {% end %}\nend",
          "class B\n  {% for name in %w[page pinned].map(&.id) %}\n    property {{ name }} : String\n  {% end %}\nend",
          "class B\n  NAMES = %w[page pinned]\n  {% for name in NAMES %}\n    property {{ name.id }} : String\n  {% end %}\nend",
          "macro form(names)\n  class B\n  end\nend\nform [:page, :pinned]",
          "macro form(*names)\n  class B\n  end\nend\nform page, pinned",
          "form B, [:page, :pinned]",
          "form B, page, pinned",
          "class B\n  macro finished\n    def pinned\n    end\n  end\nend",
          "class B\n  property pinned : \nend",
        ].each do |other|
          types({"src/a.cr" => typed, "src/b.cr" => other}, "pinned").should be_empty
        end
        types({"src/a.cr" => typed}, "pinned").should eq %w[Bool]
      end

      it "gives nothing for a name that a call outside of a type may declare" do
        typed = "class A\n  property pinned : Bool\nend\n"
        [
          "form \"query\", :pinned, String",
          "form do\n  field :pinned, String?\nend",
          "form do\n  field \"pinned\", String | Nil\nend",
          "form do\n  field pinned, Array(String)\nend",
          "form do\n  field :pinned, :string\nend",
          "form do\n  string :pinned\nend",
          "form do\n  string! :pinned\nend",
          "form.field(\"pinned\", {String, Nil})",
          "form.field(name: :pinned, type: String)",
          "form.field(name: \"pinned\", type: :string)",
          "form [{name: \"pinned\", type: String}]",
          "FIELDS = [{\"pinned\", String}]",
          "form do |f|\n  f.text \"pinned\"\nend",
          "form do\n  text pinned\nend",
          "form do\n  pinned String\nend",
          "form do |f|\n  f.pinned(String?)\nend",
          "Query = Form.define(pinned: String)",
          "Query = Form.define(pinned: String?)",
          "form \"query\", {page: Int32, pinned: String | Nil}",
          "form \"query\", {pinned: {type: String, size: 10}}",
          "form \"query\", {\"pinned\" => String}",
          "FIELDS = {pinned: String}",
          "class Query < Form(pinned: String)\nend",
        ].each do |other|
          types({"src/a.cr" => typed, "src/b.cr" => other}, "pinned").should be_empty
          types({"src/a.cr" => typed, "lib/dep/src/dep.cr" => other}, "pinned").should be_empty
        end
      end

      it "does not take a value for the name of a member" do
        typed = "class A\n  property pinned : Bool\nend\n"
        [
          "class B\n  get \"/boards\" do\n    pinned = true\n    html pinned\n  end\nend",
          "class B\n  delete(item.pinned)\nend",
          "class B\n  def run\n    html pinned\n  end\nend",
          "text_field pinned",
          "form [:page, :pinned]",
          "class B\n  NAMES = %w[page pinned]\nend",
          "form do\n  pinned 1\nend",
          "form do\n  number :pinned\nend",
          "form(pinned: 1, page: Page.new)",
          "ITEM = {pinned: true, page: page.pinned}",
          "ITEM = {\"pinned\" => \"page\"}",
          "ITEM = {name: \"pinned\", size: 1}",
          "ITEM = {\"pinned\", 1}",
          "form.field(name: :pinned, size: 1)",
          "pinned Page",
          "form(1 | 2, :pinned)",
        ].each do |other|
          types({"src/a.cr" => typed, "src/b.cr" => other}, "pinned").should eq %w[Bool]
        end
      end

      it "gives nothing for a type of the project that has the name of a number type" do
        member = "class Bill\n  getter pinned : Number\nend\n"
        [
          "module Shop\n  struct Number\n  end\nend",
          "struct Shop::Number\nend",
          "class Number\nend",
          "class Shop\n  record Number, text : String\nend",
          "class Shop\n  alias Number = String\nend",
          "module Shop\n  enum Number\n    One\n  end\nend",
          "module Shop\n  struct Number\n",
        ].each do |type|
          types({"src/a.cr" => member, "src/b.cr" => type}, "pinned").should be_empty
          types({"src/a.cr" => member, "lib/dep/src/dep.cr" => type}, "pinned").should be_empty
          types({"src/b.cr" => type}, "pinned", member).should be_empty
          types({"src/a.cr" => member.sub("Number", "Number?"), "src/b.cr" => type}, "pinned").should be_empty
        end
        types(Hash(String, String).new, "pinned", member + "module Shop\n  struct Number\n  end\nend").should be_empty
        types({"src/a.cr" => member, "src/b.cr" => "module Shop\n  struct Time\n  end\nend"}, "pinned").should eq %w[Number]
        types({"src/a.cr" => member, "src/b.cr" => "struct Number\n  def twice\n  end\nend"}, "pinned").should eq %w[Number]
      end

      it "gives nothing for a name that a file without checks declares too" do
        typed = {"src/a.cr" => "class A\n  property pinned : Bool\nend"}
        text = "class B\n  property pinned : String\nend"
        %w[app/samples/sample.cr shared/test/query.cr src/query_spec.cr .gen/query.cr lib/query.cr].each do |path|
          types(typed.merge({path => text}), "pinned").should be_empty
          types(typed.merge({path => "class B\n  def run(pinned)\n  end\nend"}), "pinned").should eq %w[Bool]
        end
        types(typed.merge({"spec/query.cr" => text}), "pinned").should eq %w[Bool]
      end

      it "gives nothing for a name that a dependency has too" do
        typed = {"src/a.cr" => "class A\n  property pinned : Bool\nend"}
        [
          "def pinned\n  end",
          "property pinned : String",
          "getter port : Int32,\n    pinned : String",
          "getter(pinned : String) { \"\" }",
          "@[JSON::Field(key: \"x\")] getter pinned : String",
          "attribute pinned : String",
          "table do\n    column pinned : String\n  end",
          "record Page,\n    # The number.\n    port : Int32,\n    # The mark.\n    pinned : String",
          "macro included\n    getter pinned : String\n  end",
          "macro included\n    attribute pinned : String\n  end",
          "macro included\n    getter page : Int32; getter pinned : String\n  end",
          "macro included\n    field :pinned, String\n  end",
          "{% begin %}include Page; getter pinned : String{% end %}",
          "{% if flag?(:x) %} getter? pinned : String {% end %}",
          "property pinned : ",
        ].each do |member|
          types(typed.merge({"lib/dep/src/dep.cr" => "class Dep\n  #{member}\nend"}), "pinned").should be_empty
        end
        ["attribute pinned_at : String", "def close(pinned : Bool)\n    pinned\n  end", "# pinned", "attribute port : ", "macro included\n    getter unpinned : String\n  end"].each do |other|
          types(typed.merge({"lib/dep/src/dep.cr" => "class Dep\n  #{other}\nend"}), "pinned").should eq %w[Bool]
        end
      end

      it "gives nothing for a name that only a dependency or a spec file declares" do
        types({"lib/dep/src/dep.cr" => "class A\n  property pinned : Bool\nend"}, "pinned").should be_empty
        types({"spec/a_spec.cr" => "class A\n  property pinned : Bool\nend"}, "pinned").should be_empty
      end

      it "gives nothing for the members of request objects and their values" do
        %w[params query_params headers cookies body path query url json files data resource size filename name content_length children content row].each do |name|
          types({"src/a.cr" => "class A\n  property #{name} : Bool\nend"}, name).should be_empty
        end
      end
    end
  end
end
