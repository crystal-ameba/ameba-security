require "../../spec_helper"

module Ameba::Security::Flow
  describe Tracer do
    describe "sources" do
      it "returns the source node" do
        origin_of("sink(params)").should eq "params"
      end

      it "returns nil without a source" do
        origin_of("sink(foo)").should be_nil
        origin_of("sink(\"literal\")").should be_nil
      end

      it "returns the matching node of the longest source expression" do
        origin_of("sink(env.params.url[\"id\"].strip)").should eq "env.params.url[\"id\"]"
      end
    end

    describe "local variables" do
      it "follows assignments" do
        origin_of("a = params[\"x\"]\nb = a\nsink(b)").should eq "params[\"x\"]"
      end

      it "follows any assigned value" do
        origin_of("a = \"safe\"\na = params\nsink(a)").should eq "params"
      end

      it "follows operator assignments" do
        origin_of("a = \"safe\"\na += params[\"x\"]\nsink(a)").should eq "params[\"x\"]"
      end

      it "follows multiple assignment" do
        origin_of("a, b = \"x\", params[\"y\"]\nsink(b)").should eq "params[\"y\"]"
      end

      it "ignores assignments made after the call" do
        origin_of("a = \"safe\"\nsink(a)\na = params").should be_nil
      end

      it "follows assignments made in blocks to outer names" do
        origin_of("a = \"safe\"\n[1].each { a = params }\nsink(a)").should eq "params"
      end

      it "resolves values in the frame of the assignment" do
        origin_of("a = \"\"\nitems = params\nitems.each { |i| a = i }\nsink(a)").should eq "params"
      end

      it "does not know unassigned names" do
        origin_of("sink(a)").should be_nil
      end

      it "survives self referencing assignments" do
        origin_of("a = \"\"\na = a.strip\nsink(a)").should be_nil
        origin_of("a = params\na = a.strip\nsink(a)").should eq "params"
      end

      it "survives mutual references" do
        origin_of("a = \"\"\nb = a\na = b + \"x\"\nsink(a)").should be_nil
      end

      it "stops at a depth limit" do
        chain = (1..Tracer::MAX_DEPTH + 10).map { |i| "v#{i} = v#{i - 1}" }.join('\n')
        origin_of("v0 = params\n#{chain}\nsink(v#{Tracer::MAX_DEPTH + 10})").should be_nil
      end

      it "treats def parameters as unknown" do
        origin_of("def run(a)\n  sink(a)\nend").should be_nil
      end
    end

    describe "block parameters" do
      it "derives from the receiver of the owner call" do
        origin_of("params.each { |k| sink(k) }").should eq "params"
      end

      it "derives through a receiver chain" do
        origin_of("params[\"list\"].split(\",\").each { |part| sink(part) }").should eq "params[\"list\"]"
      end

      it "is unknown when the owner has no receiver" do
        origin_of("loop { |k| sink(k) }").should be_nil
      end

      it "is unknown for proc parameters" do
        origin_of("->(k : String) { sink(k) }").should be_nil
      end
    end

    describe "calls" do
      it "follows the receiver" do
        origin_of("sink(params[\"a\"].strip.downcase)").should eq "params[\"a\"]"
      end

      it "ignores arguments of calls on variables" do
        origin_of("sink(foo.bar(params))").should be_nil
      end

      it "follows arguments of calls on constants" do
        origin_of("sink(File.join(\"a\", params[\"b\"]))").should eq "params[\"b\"]"
        origin_of("sink(URI.parse(params[\"u\"]))").should eq "params[\"u\"]"
        origin_of("sink(Path.new(params[\"u\"]))").should eq "params[\"u\"]"
      end

      it "follows arguments of propagating methods" do
        origin_of("sink(\"a\" + params[\"b\"])").should eq "params[\"b\"]"
        origin_of("sink(\"a %s\" % params[\"b\"])").should eq "params[\"b\"]"
        origin_of("sink([\"a\", params[\"b\"]].join(\" \"))").should eq "params[\"b\"]"
        origin_of("sink(\"a\".sub(\"a\", params[\"b\"]))").should eq "params[\"b\"]"
        origin_of("sink(\"a\".gsub(\"a\", params[\"b\"]))").should eq "params[\"b\"]"
        origin_of("sink(\"a\".insert(1, params[\"b\"]))").should eq "params[\"b\"]"
        origin_of("sink(sprintf(\"%s\", params[\"b\"]))").should eq "params[\"b\"]"
      end

      it "is unknown for calls without receiver" do
        origin_of("sink(foo(params))").should be_nil
      end

      it "follows try with a short block" do
        origin_of("sink(params[\"a\"]?.try(&.strip))").should eq "params[\"a\"]?"
      end

      it "follows not_nil! and casts" do
        origin_of("sink(params[\"a\"]?.not_nil!)").should eq "params[\"a\"]?"
        origin_of("sink(params[\"a\"].as(String))").should eq "params[\"a\"]"
        origin_of("sink(params[\"a\"].as?(String))").should eq "params[\"a\"]"
      end
    end

    describe "neutral methods" do
      %w[to_i to_i64 to_u32 to_f size bytesize count empty? nil? hexdigest hexstring hash].each do |name|
        it "stops at #{name}" do
          origin_of("sink(params[\"a\"].#{name})").should be_nil
        end
      end

      it "stops at comparisons and predicates" do
        origin_of("sink(params[\"a\"] == \"x\")").should be_nil
        origin_of("sink(params[\"a\"].includes?(\"x\"))").should be_nil
        origin_of("sink(params[\"a\"].starts_with?(\"x\"))").should be_nil
        origin_of("sink(params[\"a\"].matches?(/x/))").should be_nil
        origin_of("sink(params[\"a\"].in?(%w[a b]))").should be_nil
      end

      it "stops at a neutral call in the middle of a chain" do
        origin_of("sink(\"a\" + params[\"a\"].to_i.to_s)").should be_nil
      end

      it "accepts a custom neutral set" do
        tracer = Tracer.new([RequestSource.new] of TaintSource, neutral_methods: %w[size])
        visit_flow("sink(params[\"a\"].to_i)\nsink(params[\"a\"].size)") do |node, frame|
          next unless node.is_a?(Crystal::Call) && node.name == "sink"

          result = tracer.origin(node.args.first, frame)
          node.args.first.to_s.ends_with?("to_i") ? result.should_not(be_nil) : result.should(be_nil)
        end
      end

      it "takes precedence over sources" do
        origin_of("sink(params.size)").should be_nil
      end
    end

    describe "sanitizers" do
      it "returns nil for a sanitized node" do
        origin_of("sink(Process.quote(params[\"a\"]))", sanitizers: %w[Process.quote]).should be_nil
      end

      it "supports method name patterns" do
        origin_of("sink(params[\"a\"].escape)", sanitizers: %w[#escape]).should be_nil
      end

      it "stops sanitized values in the middle of an expression" do
        origin_of("sink(\"a \#{Process.quote(params[\"a\"])}\")", sanitizers: %w[Process.quote]).should be_nil
      end

      it "still finds unsanitized pieces" do
        code = "sink(\"\#{Process.quote(params[\"a\"])} \#{params[\"b\"]}\")"
        origin_of(code, sanitizers: %w[Process.quote]).should eq "params[\"b\"]"
      end

      it "stops sanitized assigned values" do
        origin_of("a = Process.quote(params[\"a\"])\nsink(a)", sanitizers: %w[Process.quote]).should be_nil
      end
    end

    describe "composite nodes" do
      it "follows string interpolation pieces" do
        origin_of("sink(\"x \#{params[\"a\"]} y\")").should eq "params[\"a\"]"
        origin_of("sink(\"x \#{foo} y\")").should be_nil
      end

      it "follows regex literals" do
        origin_of("sink(/\#{params[\"a\"]}/)").should eq "params[\"a\"]"
      end

      it "follows either side of || and &&" do
        origin_of("sink(foo || params[\"a\"])").should eq "params[\"a\"]"
        origin_of("sink(params[\"a\"] && foo)").should eq "params[\"a\"]"
      end

      it "follows if, unless and ternary branches" do
        origin_of("sink(foo ? \"a\" : params[\"a\"])").should eq "params[\"a\"]"
        origin_of("sink(if foo\n  params[\"a\"]\nend)").should eq "params[\"a\"]"
        origin_of("sink(unless foo\n  \"a\"\nelse\n  params[\"a\"]\nend)").should eq "params[\"a\"]"
      end

      it "follows case branches" do
        origin_of("sink(case foo\nwhen 1\n  \"a\"\nwhen 2\n  params[\"a\"]\nend)").should eq "params[\"a\"]"
        origin_of("sink(case foo\nwhen 1\n  \"a\"\nelse\n  params[\"a\"]\nend)").should eq "params[\"a\"]"
      end

      it "follows the last expression of a sequence" do
        origin_of("sink((foo; params[\"a\"]))").should eq "params[\"a\"]"
        origin_of("sink((params[\"a\"]; foo))").should be_nil
      end

      it "follows array, tuple and hash literals" do
        origin_of("sink([\"a\", params[\"b\"]])").should eq "params[\"b\"]"
        origin_of("sink({\"a\", params[\"b\"]})").should eq "params[\"b\"]"
        origin_of("sink({\"a\" => params[\"b\"]})").should eq "params[\"b\"]"
        origin_of("sink({params[\"k\"] => 1})").should eq "params[\"k\"]"
      end

      it "follows exception handler bodies, rescues and else" do
        origin_of("sink(begin\n  params[\"a\"]\nrescue\n  \"x\"\nend)").should eq "params[\"a\"]"
        origin_of("sink(begin\n  foo\nrescue\n  params[\"a\"]\nend)").should eq "params[\"a\"]"
        origin_of("sink(begin\n  foo\nrescue\n  bar\nelse\n  params[\"a\"]\nend)").should eq "params[\"a\"]"
        origin_of("sink(begin\n  foo\nrescue\n  \"x\"\nend)").should be_nil
      end

      it "follows named tuple values" do
        origin_of("sink({a: \"x\", b: params[\"b\"]})").should eq "params[\"b\"]"
        origin_of("sink({a: \"x\"})").should be_nil
      end

      it "follows splats" do
        origin_of("sink(*params[\"a\"])").should eq "params[\"a\"]"
      end

      it "is unknown for instance variables, constants and literals" do
        origin_of("sink(@a)").should be_nil
        origin_of("sink(A)").should be_nil
        origin_of("sink(1)").should be_nil
      end
    end

    describe "multiple sources" do
      it "matches any source" do
        sources = [ParamSource.new("a"), ParamSource.new("b")] of TaintSource
        origin_of("def run(a, b)\n  sink(\"\#{b}\")\nend", sources).should eq "b"
      end
    end

    describe "argument methods" do
      it "follows arguments of a configured method" do
        tracer = Tracer.new([RequestSource.new] of TaintSource, argument_methods: Tracer::ARGUMENT_METHODS + ["/"])
        visit_flow("sink(base / params[\"x\"])") do |node, frame|
          next unless node.is_a?(Crystal::Call) && node.name == "sink"

          tracer.origin(node.args.first, frame).try(&.to_s).should eq "params[\"x\"]"
        end
      end

      it "ignores arguments of other methods by default" do
        origin_of("sink(base / params[\"x\"])").should be_nil
      end
    end
  end
end
