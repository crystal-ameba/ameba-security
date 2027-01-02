require "../../spec_helper"

private def indirect_of(code : String) : String?
  tracer = Flow::Tracer.new([Flow::RequestSource.new] of Flow::TaintSource)
  result = nil
  visit_flow(code) do |node, frame|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    result = tracer.reach(node.args.first, frame).try { |found| found.origin if found.route.through_call? }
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

private def reach_of(
  code : String,
  sources : Array(Flow::TaintSource) = [Flow::RequestSource.new] of Flow::TaintSource,
  sanitizers : Array(String) = Array(String).new,
) : {String, Bool}?
  tracer = Flow::Tracer.new(sources, Flow::CallPatternSet.new(sanitizers))
  result = nil
  visit_flow(code) do |node, frame|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    result = tracer.reach(node.args.first, frame)
  end
  result.try { |reach| {reach.origin.to_s, reach.direct} }
end

private def route_of(code : String) : Flow::Tracer::Route?
  tracer = Flow::Tracer.new([Flow::RequestSource.new] of Flow::TaintSource)
  result = nil
  visit_flow(code) do |node, frame|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    result = tracer.reach(node.args.first, frame).try(&.route)
  end
  result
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
        origin_of("sink(Repository.find_variable(params[\"x\"]))").should be_nil
        origin_of("sink(REPOSITORY.find_variable(params[\"x\"])[\"f\"])").should be_nil
        origin_of("sink(ENV.fetch(params[\"x\"], \"a\"))").should be_nil
        origin_of("sink(Other::File.read(params[\"x\"]))").should be_nil
      end

      it "does not take a project type under a namespace of the standard library for one of its types" do
        origin_of("sink(HTTP::Repository.find_variable(params[\"x\"]))").should be_nil
        indirect_of("sink(HTTP::Repository.find_variable(params[\"x\"]))").should eq "params[\"x\"]"
      end

      it "carries arguments into a call on an aliased type of the standard library" do
        origin_of("alias Files = File\nsink(Files.join(params[\"x\"]))").should eq "params[\"x\"]"
      end

      it "reports an indirect origin for a call the engine cannot see into" do
        indirect_of("sink(Repository.find_variable(params[\"x\"]))").should eq "params[\"x\"]"
        indirect_of("sink(REPOSITORY.find_variable(params[\"x\"])[\"f\"])").should eq "params[\"x\"]"
        indirect_of("sink(helper(params[\"x\"]))").should eq "params[\"x\"]"
        indirect_of("v = Repository.find_variable(params[\"x\"])\nsink(v)").should eq "params[\"x\"]"
      end

      it "reports no indirect origin when the origin is direct or absent" do
        indirect_of("sink(params[\"x\"])").should be_nil
        indirect_of("sink(File.join(params[\"x\"]))").should be_nil
        indirect_of("sink(\"a\")").should be_nil
        indirect_of("sink(Repository.find_variable(\"a\"))").should be_nil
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

      it "reports an indirect origin for a block that hands request data to such a call" do
        reach_of("sink(params[\"x\"].try { |x| helper(x) })").should eq({"params[\"x\"]", false})
        reach_of("sink(params[\"x\"].try { |x| TABLE[x] })").should be_nil
        reach_of("sink(params[\"x\"].try { |x| File.join(\"a\", x) })").should eq({"params[\"x\"]", true})
      end

      it "reports an indirect origin for the parameter of a block when such a call gets request data" do
        reach_of("Pool.map(params[\"x\"]) { |x| sink(x) }").should eq({"params[\"x\"]", false})
        reach_of("sink(Pool.map(params[\"x\"]) { |x| x })").should eq({"params[\"x\"]", false})
      end

      it "reports an indirect origin for a name that such a call gave a new value" do
        reach_of("a = params[\"x\"]\na = helper(a)\nsink(a)").should eq({"params[\"x\"]", false})
        reach_of("a = params[\"x\"]\na = Repository.find_variable(a)\na = a.strip\nsink(a)").should eq({"params[\"x\"]", false})
        reach_of("a = params[\"x\"]\na = helper(a) if b\nsink(a)").should eq({"params[\"x\"]", true})
      end

      it "keeps calls on a request value direct" do
        origin_of("sink(params[\"x\"].strip.downcase)").should eq "params[\"x\"]"
      end
    end

    describe "a new value that may hold the old one" do
      source = "params[\"x\"]"

      {
        "a block"                       => %q(a = String.build { |io| io << a }),
        "a block with another name"     => %q(b = a.strip; a = String.build { |io| io << b }),
        "a lookup with a block"         => %q(a = ITEMS.fetch(a) { |key| key }),
        "a lookup with a fallback"      => %q(a = ITEMS.fetch(a, a)),
        "a list filled in a block"      => %q(b = [] of String; a.each_char { |c| b << c }; a = b.join),
        "the name of a filled list"     => %q(b = [] of String; b << a; a = b),
        "a text with a filled list"     => %q(b = [] of String; b << a; a = "x#{b}"),
        "a buffer"                      => %q(b = IO::Memory.new; b << a; a = b.to_s),
        "yield"                         => %q(a = yield a),
        "a proc"                        => %q(a = ->{ a }.call),
        "a part of a match"             => %q(a = $1),
        "a macro expression"            => %q(a = {{ a }}),
        "a macro condition"             => %q(a = {% if flag?(:linux) %} a {% else %} "x" {% end %}),
        "a macro loop"                  => %q(a = {% for _ in [1] %} a {% end %}),
        "a method of the same class"    => %q(a = helper),
        "a method of another variable"  => %q(a = row.name),
        "a method of a project type"    => %q(CACHE["x"] = a; a = CACHE["x"]),
        "a method of a clean value"     => %q(a = a.to_i.clamp(1, 9)),
        "a clean and an unknown part"   => %q(a = "#{a.to_i}#{row.name}"),
        "an unknown branch"             => %q(a = b ? a.to_i : row.name),
        "a block of a constant list"    => %q(a = LIST.sum("") { |x| x + a }),
        "two values one after another"  => %q(a = row.name; a = other.name),
        "a value that is changed later" => %q(a = row.name; a = a.strip; a = "#{a}.txt"),
      }.each do |way, statements|
        it "leaves an indirect origin after #{way}" do
          reach_of("def run\n  a = #{source}\n  #{statements}\n  sink(a)\nend").should eq({source, false})
        end
      end

      {
        "a literal"                   => %q(a = "x"),
        "a constant"                  => %q(a = NAME),
        "a number"                    => %q(a = a.to_i),
        "a text with a number"        => %q(a = "x/#{a.to_i}.txt"),
        "a list of clean values"      => %q(a = ["x", a.to_i]),
        "a branch with clean values"  => %q(a = b ? a.to_i : 0),
        "a rescue with clean values"  => %q(a = begin; a.to_i; rescue; 0; end),
        "a clean value before others" => %q(a = "x"; a = row.name; a = String.build { |io| io << a }),
      }.each do |way, statements|
        it "leaves no origin after #{way}" do
          reach_of("def run\n  a = #{source}\n  #{statements}\n  sink(a)\nend").should be_nil
        end
      end

      it "leaves no origin after a sanitizer" do
        reach_of("a = #{source}\na = Process.quote(a)\nsink(a)", sanitizers: %w[Process.quote]).should be_nil
        reach_of("a = #{source}\na = \"-x \#{Process.quote(a)}\"\nsink(a)", sanitizers: %w[Process.quote]).should be_nil
        reach_of("a = #{source}\na = Process.quote(a)\nsink(a)").should eq({source, true})
      end

      it "leaves an indirect origin for another name that got the value before a clean one" do
        reach_of("a = #{source}\na = row.name\nb = a\na = \"x\"\nsink(a + b)").should eq({source, false})
        reach_of("a = #{source}\na = row.name\na = \"x\"\nb = a\nsink(a + b)").should be_nil
      end

      it "leaves an indirect origin that a block may assign after a clean value" do
        reach_of("a = \"\"\nsocket.on_message { a = helper(#{source}) }\na = \"x\"\nsink(a)").should eq({source, false})
        reach_of("a = \"\"\nsocket.on_message { a = helper(#{source}); a = \"x\"; sink(a) }").should be_nil
      end

      it "leaves an indirect origin after a long row of such values" do
        rows = Tracer::MAX_DEPTH + 10
        reach_of("a = #{source}\n#{"a = String.build { |io| io << a }\n" * rows}sink(a)").should eq({source, false})
      end

      it "leaves an indirect origin for the parameter of a route" do
        code = ->(statements : String) { "class Pages\n  @[AC::Route::GET(\"/:name\")]\n  def show(name : String)\n    #{statements}\n    sink(name)\n  end\nend" }
        reach_of(code.call("name = String.build { |io| io << name }")).should eq({"name", false})
        reach_of(code.call("name = row.name; name = name.strip")).should eq({"name", false})
        reach_of(code.call("name = name.to_i")).should be_nil
        reach_of(code.call("name = \"x\"; name = row.name")).should be_nil
      end

      it "leaves no origin for the parameter of another method" do
        reach_of("def show(name : String)\n  name = row.name\n  sink(name)\nend").should be_nil
      end
    end

    describe "request data only by its name" do
      file = %("file")
      indirect_file = {"params[\"file\"]", false}

      it "reads an untyped argument as an indirect origin" do
        reach_of("def load(params)\n  sink(params[#{file}])\nend").should eq indirect_file
        origin_of("def load(params)\n  sink(params[#{file}])\nend").should be_nil
      end

      it "reads an argument that maps names to values as an indirect origin" do
        reach_of("def load(params : Hash(String, String))\n  sink(params[#{file}])\nend").should eq indirect_file
        origin_of("def load(params : Hash(String, String))\n  sink(params[#{file}])\nend").should be_nil
      end

      it "reads a block argument as an indirect origin" do
        reach_of("items.each { |params| sink(params[#{file}]) }").should eq indirect_file
        origin_of("items.each { |params| sink(params[#{file}]) }").should be_nil
      end

      it "reads an argument named cookies as an indirect origin" do
        reach_of("def load(cookies)\n  sink(cookies[\"id\"])\nend").should eq({"cookies[\"id\"]", false})
      end

      it "reads an instance variable set through the initializer as an indirect origin" do
        code = "class Settings\n  def initialize(@params)\n  end\n\n  def load\n    sink(@params[#{file}])\n  end\nend"
        reach_of(code).should eq({"@params[\"file\"]", false})
        origin_of(code).should be_nil
      end

      it "reads an accessor declared with a type as an indirect origin" do
        code = "class Settings\n  getter params : Hash(String, String)\n\n  def load\n    sink(params[#{file}])\n  end\nend"
        reach_of(code).should eq indirect_file
        origin_of(code).should be_nil
      end

      it "reads an untyped accessor as an indirect origin" do
        %w[getter property getter! property!].each do |macro_name|
          code = "class Settings\n  #{macro_name} params\n\n  def load\n    sink(params[#{file}])\n  end\nend"
          reach_of(code).should eq indirect_file
        end
      end

      it "keeps the origin of a local assigned from such a value indirect" do
        reach_of("def load(params)\n  name = params[#{file}]\n  sink(name)\nend").should eq indirect_file
        origin_of("def load(params)\n  name = params[#{file}]\n  sink(name)\nend").should be_nil
      end

      it "prefers a direct origin to a handed in one" do
        reach_of("def load(params)\n  sink(\"\#{params[#{file}]}\#{env.params.query[\"x\"]}\")\nend").should eq({"env.params.query[\"x\"]", true})
      end

      it "keeps the accessor of the framework without receiver direct" do
        reach_of("class Settings\n  def load\n    sink(params[#{file}])\n  end\nend").should eq({"params[\"file\"]", true})
        reach_of("class Settings\n  getter other : String\n\n  def load\n    sink(params[#{file}])\n  end\nend").should eq({"params[\"file\"]", true})
        reach_of("sink(cookies[\"id\"])").should eq({"cookies[\"id\"]", true})
      end

      it "keeps members of a context or request root direct" do
        reach_of("def load(env)\n  sink(env.params.url[#{file}])\nend").should eq({"env.params.url[\"file\"]", true})
        reach_of("def load(context)\n  sink(context.request.cookies)\nend").should eq({"context.request.cookies", true})
      end

      it "keeps an argument of a documented type direct" do
        reach_of("def load(params : HTTP::Request)\n  sink(params.cookies)\nend").should eq({"params.cookies", true})
      end

      it "keeps routed parameters, declared parameters and configured sources direct" do
        reach_of("@[ARTA::Get(\"/files\")]\ndef show(name : String)\n  sink(name)\nend").should eq({"name", true})
        reach_of("class Show < Action\n  param name : String\n\n  def run\n    sink(name)\n  end\nend").should eq({"name", true})
        extra = [Flow::RequestSource.new(Flow::CallPatternSet.from_config(["current_input"]))] of Flow::TaintSource
        reach_of("sink(current_input)", extra).should eq({"current_input", true})
      end

      it "keeps the roots known by other names direct" do
        reach_of("def load(request)\n  sink(request.cookies)\nend").should eq({"request.cookies", true})
        reach_of("def load(env)\n  sink(env.params.query[#{file}])\nend").should eq({"env.params.query[\"file\"]", true})
      end

      it "tells the three routes apart" do
        route_of("def load(params)\n  sink(params[#{file}])\nend").should eq Flow::Tracer::Route::HandedIn
        route_of("def load\n  sink(params[#{file}])\nend").should eq Flow::Tracer::Route::Direct
        route_of("def load(params)\n  sink(helper(params[#{file}]))\nend").should eq Flow::Tracer::Route::ThroughCall
        route_of("def load\n  sink(helper(params[#{file}]))\nend").should eq Flow::Tracer::Route::ThroughCall
        route_of("def load(params)\n  sink(\"a\")\nend").should be_nil
      end

      it "lets a direct origin win over a handed in one and a handed in one over a call" do
        route_of("def load(params)\n  sink(\"\#{params[#{file}]}\#{params[\"x\"]}\")\nend").should eq Flow::Tracer::Route::HandedIn
        route_of("def load(params)\n  sink(helper(params[#{file}], env.params.query[\"x\"]))\nend").should eq Flow::Tracer::Route::ThroughCall
        route_of("def load(params)\n  sink(\"\#{helper(params[#{file}])}\#{env.params.query[\"x\"]}\")\nend").should eq Flow::Tracer::Route::Direct
        route_of("def load(params)\n  sink(\"\#{helper(env.params.query[\"x\"])}\#{params[#{file}]}\")\nend").should eq Flow::Tracer::Route::HandedIn
      end

      it "reads the value of an accessor that the class declares as its instance variable" do
        code = "class Handler\n  getter params : HTTP::Params\n\n  def initialize(context : HTTP::Server::Context)\n    @params = context.request.query_params\n    sink(params[#{file}])\n  end\nend"
        reach_of(code).should eq({"context.request.query_params", true})
      end

      it "reads an accessor of a list type as no request data" do
        reach_of("class Tool\n  getter params : Array(String)\n\n  def run\n    sink(params[0])\n  end\nend").should be_nil
        reach_of("class Bundle\n  getter files : Array(String)\n\n  def run\n    sink(files.first)\n  end\nend").should be_nil
        reach_of("class Job\n  getter request : Job::Request\n\n  def run\n    sink(request.path)\n  end\nend").should be_nil
      end

      it "treats an own method like an unseen call and reads its name or return type" do
        route_of("class Tool\n  def params\n  end\n\n  def run\n    sink(params[#{file}])\n  end\nend").should eq Flow::Tracer::Route::HandedIn
        route_of("class Tool\n  def params : Array(String)\n  end\n\n  def run\n    sink(params[0])\n  end\nend").should be_nil
        route_of("class Tool\n  def files\n  end\n\n  def run\n    sink(files.first)\n  end\nend").should be_nil
        route_of("class Tool\n  def run\n    sink(files.first)\n  end\nend").should eq Flow::Tracer::Route::Direct
      end

      it "does not read an argument that holds a sequence as request data" do
        reach_of("def load(params : Array(String))\n  sink(params)\nend").should be_nil
        origin_of("def load(params : Array(String))\n  sink(params)\nend").should be_nil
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
