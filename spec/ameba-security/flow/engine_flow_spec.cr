require "../../spec_helper"

private def indirect_of(code : String) : String?
  tracer = Flow::Tracer.new([Flow::RequestSource.new] of Flow::TaintSource)
  result = nil
  visit_flow(code) do |node, frame|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    result = tracer.indirect_origin(node.args.first, frame)
  end
  result.try(&.to_s)
end

private def receiver_origin_of(code : String, name : String) : String?
  tracer = Flow::Tracer.new([Flow::RequestSource.new] of Flow::TaintSource)
  origin = nil
  visit_flow(code) do |node, frame|
    next unless node.is_a?(Crystal::Call) && node.name == name

    origin = node.obj.try { |receiver| tracer.origin(receiver, frame) }
  end
  origin.try(&.to_s)
end

private def reach_of(code : String) : {String, Bool}?
  tracer = Flow::Tracer.new([Flow::RequestSource.new] of Flow::TaintSource)
  result = nil
  visit_flow(code) do |node, frame|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    result = tracer.reach(node.args.first, frame)
  end
  result.try { |reach| {reach.origin.to_s, reach.direct} }
end

private def checked_before?(code : String) : Bool?
  ast = Crystal::Parser.parse(code)
  result = nil
  Flow::Visitor.new(ast) do |node, frame|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    checks = Flow::ValueChecks.new(ast)
    result = checks.checked?(checks.seeds(node.args.first, frame), node)
  end
  result
end

module Ameba::Security::Flow
  describe Tracer do
    describe "value flow" do
      it "follows a nested assignment" do
        origin_of("a = b = params[\"x\"]\nsink(a)").should eq "params[\"x\"]"
        origin_of("a = b = params[\"x\"]\nsink(b)").should eq "params[\"x\"]"
        origin_of("a = b = \"x\"\nsink(a)").should be_nil
      end

      it "follows an operator assignment" do
        origin_of("a = \"x\"\na += params[\"x\"]\nsink(a)").should eq "params[\"x\"]"
        origin_of("a = params[\"x\"]\na += \"y\"\nsink(a)").should eq "params[\"x\"]"
        origin_of("a = nil\na ||= params[\"x\"]\nsink(a)").should eq "params[\"x\"]"
        origin_of("a = \"x\"\na += \"y\"\nsink(a)").should be_nil
      end

      it "follows a cast" do
        origin_of("v = params[\"x\"].as(String)\nsink(v)").should eq "params[\"x\"]"
        origin_of("v = params[\"x\"]?.as?(String)\nsink(v)").should eq "params[\"x\"]?"
        origin_of("v = params[\"x\"]?.not_nil!\nsink(v)").should eq "params[\"x\"]?"
      end

      it "follows an instance variable assigned in the same method" do
        origin_of("def a\n  @v = params[\"x\"]\n  sink(@v)\nend").should eq "params[\"x\"]"
        origin_of("def a\n  @v ||= params[\"x\"]\n  sink(@v)\nend").should eq "params[\"x\"]"
        origin_of("def a\n  @v = \"x\"\n  sink(@v)\nend").should be_nil
      end

      it "does not follow an instance variable across methods" do
        origin_of("def a\n  @v = params[\"x\"]\nend\ndef b\n  sink(@v)\nend").should be_nil
      end

      it "follows the argument of sub, gsub and insert" do
        origin_of("sink(\"a\".sub(\"a\", params[\"x\"]))").should eq "params[\"x\"]"
        origin_of("sink(\"a\".gsub(/a/, params[\"x\"]))").should eq "params[\"x\"]"
        origin_of("sink(\"a\".insert(1, params[\"x\"]))").should eq "params[\"x\"]"
      end

      it "does not follow the padding argument of ljust" do
        origin_of("sink(\"a\".ljust(3, params[\"x\"]))").should be_nil
      end
    end

    describe "direct and indirect origin" do
      it "does not carry a key into the value read by it" do
        origin_of("sink(TABLE.fetch(params[\"k\"], \"index\"))").should be_nil
        origin_of("sink(TABLE[params[\"k\"]])").should be_nil
        origin_of("sink(items.fetch(params[\"k\"], \"index\"))").should be_nil
        origin_of("sink(items[params[\"k\"]])").should be_nil
      end

      it "keeps a value read out of a request container" do
        origin_of("sink(params[\"k\"])").should eq "params[\"k\"]"
        origin_of("sink(params.fetch(\"k\", \"index\"))").should eq "params.fetch(\"k\", \"index\")"
      end

      it "carries arguments into a call on a type of the standard library" do
        origin_of("sink(File.join(\"a\", params[\"x\"]))").should eq "params[\"x\"]"
        origin_of("sink(Base64.decode_string(params[\"x\"]))").should eq "params[\"x\"]"
        origin_of("sink(JSON.parse(params[\"x\"]))").should eq "params[\"x\"]"
        origin_of("sink(Path[\"a\", params[\"x\"]])").should eq "params[\"x\"]"
        origin_of("sink(HTTP::Params.parse(params[\"x\"]))").should eq "params[\"x\"]"
      end

      it "does not carry arguments into a call on a constant that is not a type of the standard library" do
        origin_of("sink(Repository.lookup(params[\"x\"]))").should be_nil
        origin_of("sink(REPOSITORY.lookup(params[\"x\"])[\"f\"])").should be_nil
        origin_of("sink(ENV.fetch(params[\"x\"], \"a\"))").should be_nil
        origin_of("sink(Other::File.read(params[\"x\"]))").should be_nil
      end

      it "does not take a project type under a namespace of the standard library for one of its types" do
        origin_of("sink(HTTP::Repository.lookup(params[\"x\"]))").should be_nil
        indirect_of("sink(HTTP::Repository.lookup(params[\"x\"]))").should eq "params[\"x\"]"
      end

      it "carries arguments into a call on an aliased type of the standard library" do
        origin_of("alias Files = File\nsink(Files.join(params[\"x\"]))").should eq "params[\"x\"]"
      end

      it "reports an indirect origin for a call the engine cannot see into" do
        indirect_of("sink(Repository.lookup(params[\"x\"]))").should eq "params[\"x\"]"
        indirect_of("sink(REPOSITORY.lookup(params[\"x\"])[\"f\"])").should eq "params[\"x\"]"
        indirect_of("sink(helper(params[\"x\"]))").should eq "params[\"x\"]"
        indirect_of("v = Repository.lookup(params[\"x\"])\nsink(v)").should eq "params[\"x\"]"
      end

      it "reports no indirect origin when the origin is direct or absent" do
        indirect_of("sink(params[\"x\"])").should be_nil
        indirect_of("sink(File.join(params[\"x\"]))").should be_nil
        indirect_of("sink(\"a\")").should be_nil
        indirect_of("sink(Repository.lookup(\"a\"))").should be_nil
      end

      it "follows an argument passed by name like one passed by position" do
        origin_of("sink(URI.new(host: params[\"h\"]))").should eq %(params["h"])
        origin_of("sink(helper(name: params[\"x\"]))").should be_nil
        reach_of("sink(helper(name: params[\"x\"]))").should eq({"params[\"x\"]", false})
        reach_of("sink(TABLE.fetch(key: params[\"x\"]))").should be_nil
      end

      it "follows the parameter of a short block to the receiver of the call that owns it" do
        receiver_origin_of("params[\"x\"].try &.strip", "strip").should eq %(params["x"])
        receiver_origin_of("items.try &.strip", "strip").should be_nil
      end

      it "tells in one answer whether the origin is direct" do
        reach_of("sink(params[\"x\"])").should eq({"params[\"x\"]", true})
        reach_of("sink(helper(params[\"x\"]))").should eq({"params[\"x\"]", false})
        reach_of("sink(\"a\")").should be_nil
      end

      it "reports no indirect origin for a value read out of a collection by a request key" do
        indirect_of("sink(items.fetch(params[\"k\"], \"index\"))").should be_nil
        indirect_of("sink(TABLE[params[\"k\"]])").should be_nil
        indirect_of("sink(items[params[\"k\"]]?)").should be_nil
        indirect_of("sink(settings.dig(params[\"a\"], \"b\"))").should be_nil
        indirect_of("sink(ENV.fetch(params[\"x\"], \"a\"))").should be_nil
      end

      it "keeps calls on a request value direct" do
        origin_of("sink(params[\"x\"].strip.downcase)").should eq "params[\"x\"]"
      end
    end
  end

  describe ".composed?" do
    it "knows the format operator" do
      Flow.composed?(Crystal::Parser.parse("\"ls %s\" % v")).should be_true
      Flow.composed?(Crystal::Parser.parse("\"ls %s %s\" % {a, b}")).should be_true
      Flow.composed?(Crystal::Parser.parse("\"ls %{a}\" % {a: v}")).should be_true
      Flow.composed?(Crystal::Parser.parse("x % v")).should be_false
    end

    it "knows sprintf" do
      Flow.composed?(Crystal::Parser.parse("sprintf(\"ls %s\", v)")).should be_true
      Flow.composed?(Crystal::Parser.parse("sprintf(fmt, v)")).should be_false
      Flow.composed?(Crystal::Parser.parse("x.sprintf(\"a\", v)")).should be_false
    end

    it "knows join on an array literal" do
      Flow.composed?(Crystal::Parser.parse("[\"ls\", v].join(\" \")")).should be_true
      Flow.composed?(Crystal::Parser.parse("list.join(\" \")")).should be_false
    end
  end

  describe ".pieces" do
    it "gives the template and the values of a format" do
      Flow.pieces(Crystal::Parser.parse("\"ls %s\" % v")).map(&.to_s).should eq ["\"ls %s\"", "v"]
      Flow.pieces(Crystal::Parser.parse("\"ls %s %s\" % {a, b}")).map(&.to_s).should eq ["\"ls %s %s\"", "a", "b"]
      Flow.pieces(Crystal::Parser.parse("\"ls %{a}\" % {a: v}")).map(&.to_s).should eq ["\"ls %{a}\"", "v"]
      Flow.pieces(Crystal::Parser.parse("sprintf(\"ls %s\", v)")).map(&.to_s).should eq ["\"ls %s\"", "v"]
    end

    it "gives the elements and the separator of a join" do
      Flow.pieces(Crystal::Parser.parse("[\"ls\", v].join(\" \")")).map(&.to_s).should eq ["\"ls\"", "v", "\" \""]
    end

    it "gives a plain node itself" do
      Flow.pieces(Crystal::Parser.parse("list.join(\" \")")).map(&.to_s).should eq ["list.join(\" \")"]
    end
  end

  describe ValueChecks do
    it "finds the pattern tests of String and Regex" do
      ["x.match(/a/)", "x.match!(/a/)", "x =~ /a/", "x !~ /a/", "x.matches?(/a/)", "/a/.match(x)"].each do |check|
        ast = Crystal::Parser.parse("x = foo\n#{check}\nsink(x)")
        result = nil
        Flow::Visitor.new(ast) do |node, frame|
          next unless node.is_a?(Crystal::Call) && node.name == "sink"

          checks = Flow::ValueChecks.new(ast)
          result = checks.checked?(checks.seeds(node.args.first, frame))
        end
        result.should be_true
      end
    end

    describe "position" do
      it "counts a check that stands before the call" do
        checked_before?("x = foo\nraise \"no\" unless x.starts_with?(\"a\")\nsink(x)").should be_true
      end

      it "ignores a check that stands after the call" do
        checked_before?("x = foo\nsink(x)\nraise \"no\" unless x.starts_with?(\"a\")").should be_false
      end

      it "counts a condition written after the call it guards" do
        checked_before?("x = foo\nsink(x) if x.starts_with?(\"a\")").should be_true
        checked_before?("x = foo\nsink(x) unless x.includes?(\"..\")").should be_true
        checked_before?("x = foo\nwrap(sink(x)) if x.starts_with?(\"a\")").should be_true
      end

      it "ignores a condition written after the call that guards another statement" do
        checked_before?("x = foo\nsink(x)\nnote(1) if x.starts_with?(\"a\")").should be_false
      end

      it "keeps counting every check when no location is given" do
        ast = Crystal::Parser.parse("x = foo\nsink(x)\nx.starts_with?(\"a\")")
        result = nil
        Flow::Visitor.new(ast) do |node, frame|
          next unless node.is_a?(Crystal::Call) && node.name == "sink"

          checks = Flow::ValueChecks.new(ast)
          result = checks.checked?(checks.seeds(node.args.first, frame))
        end
        result.should be_true
      end
    end
  end

  describe RequestSource do
    it "knows the readers of HTTP::Request" do
      %w[form_params? uri method hostname host_with_port if_match if_none_match resource].each do |member|
        origin_of("sink(request.#{member})").should_not be_nil
      end
    end

    it "knows the documented members of the frameworks" do
      %w[data attributes files request_data host full_path].each do |member|
        origin_of("sink(request.#{member})").should_not be_nil
      end
      origin_of("sink(env.get_req_header?(\"x\"))").should_not be_nil
      origin_of("sink(env.get_req_cookie(\"x\"))").should_not be_nil
      origin_of("def a\n  sink(form_data)\nend").should_not be_nil
      origin_of("def a\n  sink(files)\nend").should_not be_nil
    end

    it "does not know members that are not readers of the client" do
      origin_of("sink(request.keep_alive?)").should be_nil
      origin_of("sink(request.remote_address)").should be_nil
    end

    describe "parts of a form" do
      it "treats name, filename, headers and body of a part as request data" do
        %w[filename name headers body].each do |member|
          origin_of("HTTP::FormData.parse(zz) do |part|\n  sink(part.#{member})\nend").should eq "part.#{member}"
        end
      end

      it "does not treat other members or other parsers" do
        origin_of("HTTP::FormData.parse(zz) do |part|\n  sink(part.size)\nend").should be_nil
        origin_of("Other::FormData.parse(zz) do |part|\n  sink(part.filename)\nend").should be_nil
        origin_of("items.each do |part|\n  sink(part.filename)\nend").should be_nil
      end

      it "reads the parser through an alias" do
        origin_of("alias Form = HTTP::FormData\nForm.parse(zz) do |part|\n  sink(part.filename)\nend").should eq "part.filename"
      end
    end

    describe "typed path parameters" do
      it "drops a path name that the annotation types as a scalar" do
        code = "@[Lucky::PathParam(id: UUID)]\nclass Show\n  get \"/files/:id/:name\"\n  def run\n    sink(id)\n  end\nend"
        origin_of(code).should be_nil
        origin_of(code.sub("sink(id)", "sink(name)")).should eq "name"
      end

      it "keeps a path name typed as a string or by another annotation" do
        origin_of("@[Lucky::PathParam(id: String)]\nclass Show\n  get \"/files/:id\"\n  def run\n    sink(id)\n  end\nend").should eq "id"
        origin_of("@[Other::PathParam(id: UUID)]\nclass Show\n  get \"/files/:id\"\n  def run\n    sink(id)\n  end\nend").should eq "id"
      end
    end

    describe "types of the grip controllers" do
      it "reads the Context alias inside a controller" do
        origin_of("class A\n  include Grip::Controllers::HTTP\n  def get(zz : Context)\n    sink(zz.fetch_path_params)\n  end\nend").should eq "zz.fetch_path_params"
        origin_of("class A\n  def get(zz : Context)\n    sink(zz.fetch_path_params)\n  end\nend").should be_nil
      end
    end
  end
end
