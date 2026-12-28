require "../../spec_helper"

private def kind_at_sink(code : String) : Flow::Roots::Kind?
  result = nil
  visit_flow(code) do |node, frame|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    result = Flow::Roots.kind(node.args.first, frame)
  end
  result
end

private def handed_in_at_sink(code : String) : Bool?
  result = nil
  visit_flow(code) do |node, frame|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    result = Flow::Roots.handed_in?(node.args.first, frame)
  end
  result
end

private def own_kind(declaration : String, expression : String) : Flow::Roots::Kind?
  kind_at_sink("class Tool\n  #{declaration}\n\n  def run\n    sink(#{expression})\n  end\nend")
end

private def own_handed_in(declaration : String, expression : String) : Bool?
  handed_in_at_sink("class Tool\n  #{declaration}\n\n  def run\n    sink(#{expression})\n  end\nend")
end

private def origin_text(code : String) : String?
  origin_of(code)
end

module Ameba::Security::Flow
  describe Roots do
    describe "declared type" do
      it "makes a parameter of a documented type a root whatever its name" do
        kind_at_sink("def a(zz : HTTP::Server::Context)\n  sink(zz)\nend").should eq Roots::Kind::Context
        kind_at_sink("def a(qq : HTTP::Request)\n  sink(qq)\nend").should eq Roots::Kind::Request
        kind_at_sink("def a(rr : HTTP::Server::Response)\n  sink(rr)\nend").should eq Roots::Kind::Response
      end

      it "reads the types of frameworks" do
        kind_at_sink("def a(x : AHTTP::Request)\n  sink(x)\nend").should eq Roots::Kind::Request
        kind_at_sink("def a(x : Marten::HTTP::Request)\n  sink(x)\nend").should eq Roots::Kind::Request
        kind_at_sink("def a(x : Athena::HTTP::Response)\n  sink(x)\nend").should eq Roots::Kind::Response
      end

      it "reads the type names of earlier framework releases" do
        kind_at_sink("def a(x : ATH::Request)\n  sink(x)\nend").should eq Roots::Kind::Request
        kind_at_sink("def a(x : Athena::Framework::Response)\n  sink(x)\nend").should eq Roots::Kind::Response
      end

      it "counts a nilable type and a union" do
        kind_at_sink("def a(x : HTTP::Request?)\n  sink(x)\nend").should eq Roots::Kind::Request
        kind_at_sink("def a(x : String | HTTP::Request)\n  sink(x)\nend").should eq Roots::Kind::Request
      end

      it "reads a type through an alias of the file" do
        kind_at_sink("alias Req = HTTP::Request\ndef a(x : Req)\n  sink(x)\nend").should eq Roots::Kind::Request
      end

      it "reads the type of an instance variable declared in the class" do
        kind_at_sink("class A\n  @conn : HTTP::Server::Context\n  def a\n    sink(@conn)\n  end\nend").should eq Roots::Kind::Context
        kind_at_sink("class A\n  getter conn : HTTP::Server::Context\n  def a\n    sink(@conn)\n  end\nend").should eq Roots::Kind::Context
      end

      it "reads the type of an instance variable from the initializer" do
        kind_at_sink("class A\n  def initialize(@conn : HTTP::Server::Context)\n  end\n  def a\n    sink(@conn)\n  end\nend").should eq Roots::Kind::Context
      end

      it "does not match a type with the same last name" do
        kind_at_sink("def a(x : Other::Request)\n  sink(x)\nend").should be_nil
        kind_at_sink("def a(x : My::HTTP::Request)\n  sink(x)\nend").should be_nil
      end
    end

    describe "documented position" do
      it "reads the block parameter of HTTP::Server.new" do
        kind_at_sink("HTTP::Server.new do |conn|\n  sink(conn)\nend").should eq Roots::Kind::Context
        kind_at_sink("HTTP::Server.new([h]) { |conn| sink(conn) }").should eq Roots::Kind::Context
      end

      it "does not read the block of another constant" do
        kind_at_sink("Other::Server.new do |conn|\n  sink(conn)\nend").should be_nil
      end

      it "reads the block parameter of a route call with a path" do
        kind_at_sink("get \"/a\" do |zq|\n  sink(zq)\nend").should eq Roots::Kind::Context
        kind_at_sink("post(\"/a\") { |zq| sink(zq) }").should eq Roots::Kind::Context
      end

      it "does not read a block of a call without a literal path" do
        kind_at_sink("get path do |zq|\n  sink(zq)\nend").should be_nil
        kind_at_sink("items.each do |zq|\n  sink(zq)\nend").should be_nil
      end

      it "does not read the block of a call that is not a documented route call" do
        kind_at_sink("route \"/a\" do |zq|\n  sink(zq)\nend").should be_nil
        kind_at_sink("head \"/a\" do |zq|\n  sink(zq)\nend").should be_nil
      end

      it "reads the context of filters, error handlers and websocket routes" do
        kind_at_sink("before_all do |zq|\n  sink(zq)\nend").should eq Roots::Kind::Context
        kind_at_sink("after_get \"/a\" do |zq|\n  sink(zq)\nend").should eq Roots::Kind::Context
        kind_at_sink("error 404 do |zq, ex|\n  sink(zq)\nend").should eq Roots::Kind::Context
        kind_at_sink("ws \"/a\" do |socket, zq|\n  sink(zq)\nend").should eq Roots::Kind::Context
        kind_at_sink("ws \"/a\" do |socket, zq|\n  sink(socket)\nend").should be_nil
      end

      it "reads the parameter of call in a handler" do
        kind_at_sink("class A\n  include HTTP::Handler\n  def call(zz)\n    sink(zz)\n  end\nend").should eq Roots::Kind::Context
        kind_at_sink("class A < Kemal::Handler\n  def call(zz)\n    sink(zz)\n  end\nend").should eq Roots::Kind::Context
      end

      it "does not read call of another class" do
        kind_at_sink("class A\n  def call(zz)\n    sink(zz)\n  end\nend").should be_nil
      end
    end

    describe "name" do
      it "reads the conventional names" do
        kind_at_sink("sink(env)").should eq Roots::Kind::Context
        kind_at_sink("sink(req)").should eq Roots::Kind::Request
        kind_at_sink("sink(response)").should eq Roots::Kind::Response
        kind_at_sink("sink(params)").should eq Roots::Kind::Parameters
      end

      it "does not read a name whose declared type is another class" do
        kind_at_sink("def a(env : TestEnv)\n  sink(env)\nend").should be_nil
        kind_at_sink("def a(req : Settings)\n  sink(req)\nend").should be_nil
        kind_at_sink("def a(ctx : Compiler::Context)\n  sink(ctx)\nend").should be_nil
        kind_at_sink("class A\n  @req : Settings\n  def a\n    sink(@req)\n  end\nend").should be_nil
      end

      it "keeps the name of a parameter container for collection types and untyped values" do
        kind_at_sink("def a(params : Hash(String, String))\n  sink(params)\nend").should eq Roots::Kind::Parameters
        kind_at_sink("def a(params)\n  sink(params)\nend").should eq Roots::Kind::Parameters
      end

      it "does not read a parameter container typed as a string or a number" do
        kind_at_sink("def a(params : String)\n  sink(params)\nend").should be_nil
        kind_at_sink("def a(cookies : String?)\n  sink(cookies)\nend").should be_nil
        kind_at_sink("def a(params : Int32)\n  sink(params)\nend").should be_nil
        kind_at_sink("class A\n  @cookies : String\n  def a\n    sink(@cookies)\n  end\nend").should be_nil
      end

      it "does not read a parameter container typed as a sequence" do
        kind_at_sink("def a(params : Array(String))\n  sink(params)\nend").should be_nil
        kind_at_sink("def a(params : Array(Param)?)\n  sink(params)\nend").should be_nil
        kind_at_sink("def a(params : Enumerable(DB::Any))\n  sink(params)\nend").should be_nil
        kind_at_sink("def a(query_params : Bytes)\n  sink(query_params)\nend").should be_nil
        kind_at_sink("class A\n  @params : Array(String)\n  def a\n    sink(@params)\n  end\nend").should be_nil
      end

      it "keeps the name for types that map names to values" do
        kind_at_sink("def a(params : NamedTuple(id: String))\n  sink(params)\nend").should eq Roots::Kind::Parameters
        kind_at_sink("def a(params : HTTP::Params)\n  sink(params)\nend").should eq Roots::Kind::Parameters
        kind_at_sink("def a(params : Hash(String, String)?)\n  sink(params)\nend").should eq Roots::Kind::Parameters
        kind_at_sink("def a(params : Array(String) | Hash(String, String))\n  sink(params)\nend").should eq Roots::Kind::Parameters
      end

      it "does not read a local that holds something else" do
        kind_at_sink("params = {} of String => String\nsink(params)").should be_nil
      end
    end

    describe "derived roots" do
      it "reads request and response of a context" do
        kind_at_sink("sink(env.request)").should eq Roots::Kind::Request
        kind_at_sink("sink(zz.response)").should be_nil
        kind_at_sink("def a(zz : HTTP::Server::Context)\n  sink(zz.response)\nend").should eq Roots::Kind::Response
      end

      it "reads a local assigned once from a root" do
        kind_at_sink("request = context.request\nsink(request)").should eq Roots::Kind::Request
        kind_at_sink("x = env\nsink(x)").should eq Roots::Kind::Context
        kind_at_sink("x = y = env.response\nsink(x)").should eq Roots::Kind::Response
      end

      it "does not read a local assigned twice or from another value" do
        kind_at_sink("x = env\nx = other\nsink(x)").should be_nil
        kind_at_sink("request = Mailer::Request.new\nsink(request)").should be_nil
      end

      it "reads through casts and not_nil!" do
        kind_at_sink("sink(env.as(HTTP::Server::Context))").should eq Roots::Kind::Context
        kind_at_sink("sink(env.request.not_nil!)").should eq Roots::Kind::Request
      end

      it "answers the three questions" do
        visit_flow("def a(x : HTTP::Server::Context)\n  sink(x, x.request, x.response)\nend") do |node, frame|
          next unless node.is_a?(Crystal::Call) && node.name == "sink"

          Flow::Roots.context?(node.args[0], frame).should be_true
          Flow::Roots.request?(node.args[1], frame).should be_true
          Flow::Roots.response?(node.args[2], frame).should be_true
          Flow::Roots.response?(node.args[0], frame).should be_false
        end
      end
    end

    describe "request source" do
      it "follows a renamed handler argument" do
        origin_text("def a(zz : HTTP::Server::Context)\n  sink(zz.request.path)\nend").should eq "zz.request.path"
        origin_text("def a(qq : HTTP::Request)\n  sink(qq.query_params[\"a\"])\nend").should eq "qq.query_params[\"a\"]"
        origin_text("HTTP::Server.new do |conn|\n  sink(conn.request.path)\nend").should eq "conn.request.path"
      end

      it "follows a request alias" do
        origin_text("request = context.request\nsink(request.path)").should eq "request.path"
        origin_text("q = env.request\nsink(q.headers[\"a\"])").should eq "q.headers[\"a\"]"
      end

      it "does not follow a value whose type is another class" do
        origin_text("def a(req : Settings)\n  sink(req.path)\nend").should be_nil
        origin_text("def a(env : TestEnv)\n  sink(env.params[\"a\"])\nend").should be_nil
      end
    end

    describe "accessor of the class" do
      it "reads an own accessor like its instance variable" do
        own_kind("getter request : HTTP::Request", "request").should eq Roots::Kind::Request
        own_kind("getter request", "request").should eq Roots::Kind::Request
        own_kind("getter request : Job::Request", "request.path").should be_nil
        own_kind("getter params : Array(String)", "params").should be_nil
        own_kind("getter files : Array(String)", "files").should be_nil
        own_kind("getter files", "files").should be_nil
        own_kind("getter params : Hash(String, String)", "params").should eq Roots::Kind::Parameters
        own_kind("property params", "params").should eq Roots::Kind::Parameters
      end

      it "reads the predicate and bang forms" do
        own_kind("getter! params : Hash(String, String)?", "params").should eq Roots::Kind::Parameters
        own_kind("getter! params : Hash(String, String)?", "params?").should eq Roots::Kind::Parameters
        own_kind("getter params : Hash(String, String)", "params?").should be_nil
        own_kind("property! params", "params").should eq Roots::Kind::Parameters
        own_kind("getter? cookies", "cookies?").should eq Roots::Kind::Parameters
        own_kind("getter? cookies", "cookies").should eq Roots::Kind::Parameters
      end

      it "tells an own accessor that is request data only by its name" do
        own_handed_in("getter params : Hash(String, String)", "params").should be_true
        own_handed_in("property params", "params").should be_true
        own_handed_in("getter params : Array(String)", "params").should be_false
        own_handed_in("getter request", "request").should be_false
        own_handed_in("getter other : String", "params").should be_false
      end
    end

    describe "method of the class" do
      it "reads an own method by its return type or its name" do
        own_kind("def params\nend", "params").should eq Roots::Kind::Parameters
        own_kind("def params : Array(String)\nend", "params").should be_nil
        own_kind("def params : Hash(String, String)\nend", "params").should eq Roots::Kind::Parameters
        own_kind("def request : HTTP::Request\nend", "request.path").should be_nil
        own_kind("def request : HTTP::Request\nend", "request").should eq Roots::Kind::Request
        own_kind("def request\nend", "request").should eq Roots::Kind::Request
        own_kind("def files\nend", "files").should be_nil
        own_kind("private def files\nend", "files").should be_nil
        own_kind("def self.files\nend", "files").should be_nil
      end

      it "reads a member of a module body" do
        handed_in_at_sink("module Tool\n  def files\n  end\n\n  def run\n    sink(files)\n  end\nend").should be_false
        handed_in_at_sink("module Tool\n  def params\n  end\n\n  def run\n    sink(params)\n  end\nend").should be_true
        kind_at_sink("module Tool\n  def files\n  end\n\n  def run\n    sink(files)\n  end\nend").should be_nil
        kind_at_sink("module Tool\n  def run\n    sink(files)\n  end\nend").should eq Roots::Kind::Parameters
        kind_at_sink("module Tool\n  def self.run\n    sink(files)\n  end\nend").should be_nil
      end

      it "tells an own method that is request data only by its name" do
        own_handed_in("def params\nend", "params").should be_true
        own_handed_in("def params : Array(String)\nend", "params").should be_false
        own_handed_in("def request\nend", "request").should be_false
        own_handed_in("def other\nend", "params").should be_false
      end
    end

    describe "handed in" do
      it "tells a parameters root that is request data only by its name" do
        handed_in_at_sink("def a(params)\n  sink(params)\nend").should be_true
        handed_in_at_sink("def a(params : Hash(String, String))\n  sink(params)\nend").should be_true
        handed_in_at_sink("items.each { |cookies| sink(cookies) }").should be_true
        handed_in_at_sink("class A\n  def a\n    sink(@params)\n  end\nend").should be_true
        handed_in_at_sink("class A\n  getter params : Hash(String, String)\n\n  def a\n    sink(params)\n  end\nend").should be_true
      end

      it "does not tell a root of a documented type or position" do
        handed_in_at_sink("def a(params : HTTP::Request)\n  sink(params)\nend").should be_false
        handed_in_at_sink("get \"/a\" do |env|\n  sink(env)\nend").should be_false
        handed_in_at_sink("class A\n  @params : HTTP::Request\n\n  def a\n    sink(@params)\n  end\nend").should be_false
      end

      it "does not tell the accessor of the framework or a root known by another name" do
        handed_in_at_sink("class A\n  def a\n    sink(params)\n  end\nend").should be_false
        handed_in_at_sink("class A\n  getter other : String\n\n  def a\n    sink(params)\n  end\nend").should be_false
        handed_in_at_sink("def a(env)\n  sink(env)\nend").should be_false
      end
    end
  end
end
