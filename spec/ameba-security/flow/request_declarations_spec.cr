require "../../spec_helper"

private def declared_names(code : String) : Array(String)
  definition = Crystal::Parser.parse(code).as(Crystal::ClassDef)
  Flow::RequestDeclarations.of(definition).names.to_a.sort!
end

private def request_data?(body : String, expression : String = "name") : Bool
  !origin_of("#{body}\nsink(#{expression})").nil?
end

private def in_class(body : String, use : String = "sink(name)") : String
  "class Show < Action\n#{body}\n  def run\n    #{use}\n  end\nend"
end

module Ameba::Security::Flow
  describe RequestDeclarations do
    describe "parameter macros" do
      it "collects text parameters" do
        declared_names("class A\n  param name : String\n  param tags : Array(String)\n  param note : String?\n  param title : String = \"x\"\nend").should eq %w[name note tags title]
      end

      it "ignores parameters of other types" do
        declared_names("class A\n  param page : Int32\n  param flag : Bool = false\n  param id : UUID\n  param at : Time?\nend").should be_empty
      end

      it "ignores a parameter macro that is not a type declaration" do
        declared_names("class A\n  param name\n  param \"x\"\nend").should be_empty
      end

      it "ignores a parameter macro with a receiver" do
        declared_names("class A\n  Other.param name : String\nend").should be_empty
      end
    end

    describe "route macros" do
      %w[get post put patch delete trace].each do |verb|
        it "collects path names of #{verb}" do
          declared_names("class A\n  #{verb} \"/a/:first/b/:second\" do\n  end\nend").should eq %w[first second]
        end
      end

      it "collects path names of match" do
        declared_names("class A\n  match :get, \"/a/:name\" do\n  end\nend").should eq %w[name]
      end

      it "collects optional, named glob and unnamed glob segments" do
        declared_names("class A\n  get \"/a/?:maybe/*:rest\" do\n  end\nend").should eq %w[maybe rest]
        declared_names("class A\n  get \"/a/*\" do\n  end\nend").should eq %w[glob]
      end

      it "collects the names of every literal path" do
        declared_names("class A\n  get \"/a/:one\", \"/b/:two\" do\n  end\nend").should eq %w[one two]
      end

      it "ignores a colon that does not start a segment" do
        declared_names("class A\n  get \"/a/b:c\" do\n  end\nend").should be_empty
      end

      it "ignores a path without a literal" do
        declared_names("class A\n  get PATH do\n  end\n  get \"/a/\#{x}/:y\" do\n  end\nend").should be_empty
      end

      it "ignores other calls and calls with a receiver" do
        declared_names("class A\n  fetch \"/a/:name\"\n  head \"/a/:name\"\n  Client.get \"/a/:other\"\nend").should be_empty
      end
    end

    describe "as request data" do
      it "makes a parameter a source inside the same class" do
        origin_of(in_class("  param name : String")).should eq "name"
      end

      it "makes a parameter a source inside a route block" do
        origin_of("class Show < Action\n  param name : String\n  get \"/a\" do\n    sink(name)\n  end\nend").should eq "name"
        origin_of("class Show < Action\n  param name : String = \"x\"\n  get \"/a\" do\n    sink(name)\n  end\nend").should eq "name"
      end

      it "makes a path name a source inside a route block" do
        origin_of("class A\n  get \"/a/:name\" do\n    sink(name)\n  end\nend").should eq "name"
      end

      it "makes a path name a source in another method of the class" do
        origin_of(in_class("  get \"/a/:name\" do\n  end")).should eq "name"
      end

      it "follows the value into other expressions" do
        origin_of(in_class("  param name : String", "path = File.join(\"a\", name)\n    sink(path)")).should eq "name"
        origin_of(in_class("  param name : String", "sink(\"x/\#{name}\")")).should eq "name"
      end

      it "does not make a numeric parameter a source" do
        origin_of(in_class("  param name : Int32")).should be_nil
      end

      it "does not make an undeclared name a source" do
        origin_of(in_class("  param other : String")).should be_nil
      end

      it "does not apply to code outside a class" do
        origin_of("sink(name)").should be_nil
        origin_of("def run\n  sink(name)\nend").should be_nil
      end

      it "does not apply to code before or after the class" do
        origin_of("def before\n  sink(name)\nend\nclass A\n  param name : String\nend\ndef after\n  sink(name)\nend").should be_nil
      end

      it "does not pass to a nested class" do
        code = "class A\n  param name : String\n  class B\n    def run\n      sink(name)\n    end\n  end\nend"
        origin_of(code).should be_nil
      end

      it "does not pass to a nested module" do
        code = "class A\n  param name : String\n  module B\n    def run\n      sink(name)\n    end\n  end\nend"
        origin_of(code).should be_nil
      end

      it "keeps the names of the outer class after a nested class" do
        code = "class A\n  param name : String\n  class B\n  end\n  def run\n    sink(name)\n  end\nend"
        origin_of(code).should eq "name"
      end

      it "does not apply to a call with an argument, a receiver or a block" do
        origin_of(in_class("  param name : String", "sink(name(1))")).should be_nil
        origin_of(in_class("  param name : String", "sink(other.name)")).should be_nil
        origin_of(in_class("  param name : String", "sink(name { })")).should be_nil
      end

      it "does not apply to a method parameter with the same name" do
        origin_of("class A\n  param name : String\n  def run(name : Int32)\n    sink(name)\n  end\nend").should be_nil
      end

      it "does not apply to a local variable with the same name" do
        origin_of(in_class("  param name : String", "name = 1\n    sink(name)")).should be_nil
      end

      it "does not apply to a block parameter with the same name" do
        origin_of(in_class("  param name : String", "[1].each { |name| sink(name) }")).should be_nil
      end

      it "applies inside a block of a method" do
        origin_of(in_class("  param name : String", "[1].each { sink(name) }")).should eq "name"
      end

      it "gives frames the declarations of their class" do
        names = Array(Bool).new
        visit_flow("class A\n  param name : String\n  def run\n    sink\n  end\nend\ndef other\n  sink\nend") do |node, frame|
          names << frame.request_declarations.includes?("name") if node.is_a?(Crystal::Call) && node.name == "sink"
        end
        names.should eq [true, false]
      end
    end

    describe "accessor macros" do
      it "maps the readers declared by the class to their instance variables" do
        code = "class A\n  getter params : Hash(String, String)\n  property cookies\n  getter! form_params : Hash(String, String)?\n  property? ready = false\n  setter query_params : Hash(String, String)\nend"
        accessors = Flow::RequestDeclarations.of(Crystal::Parser.parse(code).as(Crystal::ClassDef)).accessors
        accessors.should eq({"cookies" => "@cookies", "form_params" => "@form_params", "form_params?" => "@form_params", "params" => "@params", "ready?" => "@ready"})
      end

      it "records nothing for a class without accessor macros" do
        Flow::RequestDeclarations.of(Crystal::Parser.parse("class A\n  def params\n  end\nend").as(Crystal::ClassDef)).accessors.should be_empty
      end
    end

    describe "methods of the type" do
      it "records the names and return types of the methods" do
        code = "class A\n  def params\n  end\n\n  private def items : Array(String)\n  end\nend"
        methods = Flow::RequestDeclarations.of(Crystal::Parser.parse(code).as(Crystal::ClassDef)).methods
        methods.keys.should eq %w[params items]
        methods["params"].should be_nil
        methods["items"].to_s.should eq "Array(String)"
      end

      it "records the members of a module body" do
        declarations = Flow::RequestDeclarations.of_module(Crystal::Parser.parse("module A\n  getter params\n\n  def files\n  end\nend").as(Crystal::ModuleDef))
        declarations.method?("files").should be_true
        declarations.accessor_variable("params").should eq "@params"
      end
    end
  end
end
