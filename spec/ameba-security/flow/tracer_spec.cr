require "../../spec_helper"

# Asks after the walk, when the assignments behind the call are recorded too.
private def late_reach_of(code : String) : {String, Flow::Tracer::Route}?
  tracer = Flow::Tracer.new([Flow::RequestSource.new] of Flow::TaintSource)
  asked = nil
  visit_flow(code) do |node, scope|
    asked = {node.args.first, scope} if node.is_a?(Crystal::Call) && node.name == "sink"
  end
  asked.try { |node, scope| tracer.reach(node, scope) }.try { |reach| {reach.origin.to_s, reach.route} }
end

private def late_origin_of(code : String) : String?
  late_reach_of(code).try { |origin, route| origin if route.direct? }
end

module Ameba::Security::Flow
  class CountingSource < TaintSource
    getter count = 0

    def initialize(@text : String)
    end

    def matches?(node : Crystal::ASTNode, scope : AST::Scope) : Bool
      @count += 1 if node.to_s == @text
      false
    end
  end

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

      it "resolves values in the scope of the assignment" do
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

    describe "a new value for the same name" do
      source = %q(params["x"])

      {
        "a method of the old one"           => %q(a = a.strip),
        "a chain of methods"                => %q(a = a.strip.downcase[0, 9]),
        "a part of the old one"             => %q(a = a.split(",").first),
        "a cast of the old one"             => %q(a = a.as(String)),
        "a text with the old one"           => %q(a = "#{a}.txt"),
        "a sum with the old one"            => %q(a = "x" + a),
        "a replacement in the old one"      => %q(a = a.gsub("..", "")),
        "a call of the standard library"    => %q(a = File.join("x", a)),
        "a short block on the old one"      => %q(a = a.try(&.strip)),
        "a block on the old one"            => %q(a = a.try { |x| x.strip }),
        "a list with the old one"           => %q(a = ["x", a]),
        "a fallback to the old one"         => %q(a = b || a),
        "a branch with the old one"         => %q(a = b ? "x" : a),
        "a case with the old one"           => %q(a = case b when 1 then "x" else a end),
        "a rescue with the old one"         => %q(a = b rescue a),
        "a begin block with the old one"    => %q(a = begin; b; a.strip; end),
        "an assignment of the old one"      => %q(a = b = a),
        "an assignment in the new value"    => %q(a = (b = a; b.strip)),
        "itself"                            => %q(a = a),
        "another name for the old one"      => %q(b = a; a = b),
        "a method of another name for it"   => %q(b = a.strip; c = b; a = c.downcase),
        "the same method several times"     => %q(a = a.strip; a = a.strip; a = a.strip),
        "several methods one by one"        => %q(a = a.strip; a = a.downcase; a = "#{a}.txt"),
        "a swap"                            => %q(b = "x"; a, b = b, a; a, b = b, a),
        "a multiple assignment of itself"   => %q(a, b = a.strip, "x"),
        "a multiple assignment of one text" => %q(a, b = a.split(",")),
      }.each do |action, statements|
        it "keeps the request data through #{action}" do
          origin_of("a = #{source}\n#{statements}\nsink(a)").should eq source
          late_origin_of("a = #{source}\n#{statements}\nsink(a)").should eq source
        end
      end

      it "reads every use with the value that the name had there" do
        origin_of("a = #{source}\nb = a\na = \"x\"\nsink(\"\#{a}\#{b}\")").should eq source
        origin_of("a = #{source}\nb = a\na = \"x\"\nsink(a + b)").should eq source
        origin_of("a = #{source}\nb = a\na = \"x\"\nsink([a, a, b])").should eq source
      end

      it "keeps the request data through a long row of new values" do
        rows = Tracer::MAX_DEPTH + 10
        origin_of("a = #{source}\n#{"a = a.strip.downcase\n" * rows}sink(a)").should eq source
        origin_of("a = #{source}\n#{"b = a.strip\na = b.downcase\n" * rows}sink(a)").should eq source
        origin_of("a = \"x\"\n#{"a = a.strip\n" * rows}sink(a)").should be_nil
      end

      {
        "a literal"                      => %q(a = "x"; sink(a)),
        "a call"                         => %q(a = row.name; sink(a)),
        "a value found with the old one" => %q(b = ITEMS[a]; a = b.try(&.name); sink(a)),
        "a value fetched by the old one" => %q(a = ITEMS.fetch(a, "x"); sink(a)),
        "a number of the old one"        => %q(a = a.to_i; sink(a)),
        "the last of several values"     => %q(a = params["y"]; a = "x"; sink(a)),
        "a value in begin"               => %q(begin; a = row.name; sink(a); rescue; end),
        "a value in the same branch"     => %q(if b; a = "x"; sink(a); end),
        "a value in the same loop"       => %q(while b; a = "x"; sink(a); end),
        "a value in the same block"      => %q(items.each { a = "x"; sink(a) }),
        "a value before a branch"        => %q(a = "x"; if b; sink(a); end),
        "a value before a block"         => %q(a = "x"; items.each { sink(a) }),
        "one of several values"          => %q(a, b = "x", a; sink(a)),
      }.each do |action, statements|
        it "drops the request data for #{action}" do
          origin_of("a = #{source}\n#{statements}").should be_nil
          late_origin_of("a = #{source}\n#{statements}").should be_nil
        end
      end

      it "drops the request data of an instance variable" do
        origin_of("def run\n  @a = #{source}\n  @a = \"x\"\n  sink(@a)\nend").should be_nil
        origin_of("def run\n  @a = #{source}\n  @a = @a.strip\n  sink(@a)\nend").should eq source
      end

      it "drops a value that a sanitizer replaced" do
        origin_of("a = #{source}\na = Process.quote(a)\nsink(a)", sanitizers: %w[Process.quote]).should be_nil
        origin_of("a = #{source}\na = Process.quote(a) if b\nsink(a)", sanitizers: %w[Process.quote]).should eq source
      end

      {
        "an if"                         => %q(if b; c; a = "x"; end; sink(a)),
        "the other branch"              => %q(if b; a = "x"; c; else; sink(a); end),
        "a trailing if"                 => %q(a = "x" if b; sink(a)),
        "a trailing unless"             => %q(a = "x" unless b; sink(a)),
        "a case"                        => %q(case b when 1; c; a = "x"; end; sink(a)),
        "a while loop"                  => %q(while b; c; a = "x"; end; sink(a)),
        "a block"                       => %q(items.each { c; a = "x" }; sink(a)),
        "a proc"                        => %q(b = -> { c; a = "x" }; sink(a)),
        "the right side of &&"          => %q(b && (a = "x"); sink(a)),
        "begin with a rescue"           => %q(begin; c; a = "x"; rescue; end; sink(a)),
        "begin, read in its rescue"     => %q(begin; a = "x"; c; rescue; sink(a); end),
        "begin, read in its ensure"     => %q(begin; a = "x"; c; ensure; sink(a); end),
        "an assignment with ||="        => %q(a ||= "x"; sink(a)),
        "an assignment with +="         => %q(a += "x"; sink(a)),
        "the same statement"            => %q(a = sink(a)),
        "a later statement"             => %q(sink(a); a = "x"),
        "a proc that was built earlier" => %q(b = -> { sink(a) }; a = "x"; b.call),
      }.each do |place, statements|
        it "keeps the request data after a new value in #{place}" do
          origin_of("a = #{source}\n#{statements}").should eq source
          late_origin_of("a = #{source}\n#{statements}").should eq source
        end
      end

      it "keeps request data that a block or a proc may assign later" do
        origin_of("a = \"\"\nb = -> { a = #{source} }\na = \"x\"\nb.call\nsink(a)").should eq source
        origin_of("a = \"\"\nsocket.on_message { a = #{source} }\na = \"x\"\nsink(a)").should eq source
        origin_of("a = \"\"\nsocket.on_message { a = #{source}; a = \"x\"; sink(a) }").should be_nil
      end

      it "keeps request data that the last round of a loop assigned" do
        origin_of("a = \"x\"\nwhile c\n  b = a\n  a = #{source}\n  sink(b)\nend").should eq source
        late_origin_of("a = \"x\"\nwhile c\n  sink(a)\n  a = #{source}\nend").should eq source
        late_origin_of("while c\n  a = \"x\"\n  items.each { sink(a) }\n  a = #{source}\nend").should eq source
      end

      it "keeps an indirect origin when a clean value follows the use" do
        late_reach_of("a = #{source}\na = row.name\nsink(a)\na = \"x\"").should eq({source, Tracer::Route::ThroughCall})
        late_reach_of("a = \"x\"\nwhile c\n  sink(a)\n  a = helper(#{source})\n  b\nend").should eq({source, Tracer::Route::ThroughCall})
        late_reach_of("a = #{source}\na = \"x\"\na = row.name\nsink(a)\na = \"x\"").should be_nil
      end

      it "follows a parameter that gets request data" do
        origin_of("def run(a)\n  a = #{source}\n  sink(a)\nend").should eq source
        origin_of("def run(a)\n  a = #{source}\n  a = a.strip\n  sink(a)\nend").should eq source
        origin_of("def run(a)\n  a = #{source}\n  a = \"x\"\n  sink(a)\nend").should be_nil
      end
    end

    describe "block parameters" do
      it "derives from the receiver of the owner call" do
        origin_of("params.each { |k| sink(k) }").should eq "params"
      end

      it "derives through a receiver chain" do
        origin_of("params[\"list\"].split(\",\").each { |part| sink(part) }").should eq "params[\"list\"]"
      end

      it "derives from the receiver of a call that returns the value of its block" do
        %w[try map map! map_with_index map_with_index! compact_map flat_map join].each do |name|
          origin_of("params[\"ids\"].#{name} { |id| sink(id); \"?\" }").should eq "params[\"ids\"]"
        end
      end

      it "derives from a configured source that is called like a method with a value block" do
        sources = [RequestSource.new(CallPatternSet.new(%w[Uploads.map]))] of TaintSource
        origin_of("Uploads.map(env) { |row| sink(row) }", sources).should_not(be_nil).should start_with "Uploads.map(env)"
      end

      it "stops at a sanitizer that is called like a method with a value block" do
        origin_of("params[\"names\"].map { |row| sink(row) }", sanitizers: %w[#map]).should be_nil
        origin_of("params[\"names\"].map { |row| sink(row) }", sanitizers: %w[Allowed.map]).should eq "params[\"names\"]"
      end

      it "is unknown when the owner has no receiver" do
        origin_of("loop { |k| sink(k) }").should be_nil
      end

      it "is unknown for proc parameters" do
        origin_of("->(k : String) { sink(k) }").should be_nil
      end

      %w[each_with_index map_with_index map_with_index!].each do |name|
        it "follows the elements of #{name}, not the index" do
          origin_of("params[\"ids\"].#{name} { |id, index| sink(index) }").should be_nil
          origin_of("params[\"ids\"].#{name} { |id, index| sink(id) }").should eq "params[\"ids\"]"
        end
      end

      it "takes every other parameter next to an index for an element" do
        origin_of("params.each_with_index { |(key, value), index| sink(value) }").should eq "params"
        origin_of("params.each_with_index { |key, value, index| sink(value) }").should eq "params"
        origin_of("params.each_with_index { |(key, value)| sink(value) }").should eq "params"
        origin_of("params.each_with_index { |entry| sink(entry) }").should eq "params"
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

      it "follows arguments of calls on generic types that can hold text" do
        origin_of("sink(Array(String).from_json(params[\"b\"]))").should eq "params[\"b\"]"
        origin_of("sink(Hash(String, Int32).from_json(params[\"b\"]))").should eq "params[\"b\"]"
        origin_of("sink(Array(Array(String)).from_json(params[\"b\"]))").should eq "params[\"b\"]"
        origin_of("sink(Array(Int64).from_json(params[\"b\"]))").should be_nil
        origin_of("sink(Repository(String).find_variable(params[\"b\"]))").should be_nil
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

    describe "the value of a block" do
      it "ignores the receiver when the block returns something else" do
        origin_of(%q(sink(params["ids"].map { "?" }.join(", ")))).should be_nil
        origin_of(%q(sink(params["ids"].join(", ") { "?" }))).should be_nil
        origin_of(%q(sink(params["ids"].map { |id| variables << id; "?" }.join(", ")))).should be_nil
        origin_of(%q(sink(params["ids"].map_with_index { |_, i| "$#{i + 1}" }.join(", ")))).should be_nil
        origin_of(%q(sink(params["x"]?.try { |x| x.empty? ? "a" : "b" }))).should be_nil
        origin_of(%q(sink(params["x"]?.try { }))).should be_nil
      end

      %w[try map map! map_with_index map_with_index! compact_map flat_map join].each do |name|
        it "ignores the receiver of #{name} when the block returns a size" do
          origin_of("sink(params[\"ids\"].#{name} { |id| [id.size] })").should be_nil
        end
      end

      it "ignores the receiver when only the size of a parameter is used in a nested block" do
        origin_of(%q(sink(params["ids"].map { |id| COLUMNS.map { |column| id.size }.first }))).should be_nil
      end

      %w[find find! select reject any? all? none?].each do |name|
        it "ignores a parameter that #{name} compares with fixed values" do
          origin_of("sink(params[\"sort\"]?.try { |sort| COLUMNS.#{name} { |column| column == sort } })").should be_nil
          origin_of("sink(params[\"sort\"]?.try { |sort| COLUMNS.#{name} { |column| column == sort } ? \"a\" : \"b\" })").should be_nil
        end
      end

      it "follows a parameter that is the fallback of a selection" do
        origin_of(%q(sink(params["sort"]?.try { |sort| COLUMNS.find(sort) { |column| column == sort } }))).should eq %q(params["sort"]?)
        origin_of(%q(sink(params["sort"]?.try { |sort| COLUMNS.find(if_none: sort) { |column| column == sort } }))).should eq %q(params["sort"]?)
      end

      it "follows a parameter that is used next to a selection" do
        origin_of(%q(sink(params["sort"]?.try { |sort| COLUMNS.find { |column| column == sort } || sort }))).should eq %q(params["sort"]?)
        origin_of(%q(sink(params["ids"].map { |id| id.split(",").select { |part| part != "" } }))).should eq %q(params["ids"])
      end

      it "stops at a number conversion in the block" do
        origin_of(%q(sink(params["ids"].map(&.to_i64).join(",")))).should be_nil
        origin_of(%q(sink(params["ids"].map { |id| id.to_i64 }))).should be_nil
        origin_of(%q(limit = params["limit"]?.try(&.to_i) || 10; sink(limit))).should be_nil
        origin_of(%q(sink(params["ids"]?.try { |ids| ids.split(",").reject(&.empty?).map(&.to_i) }))).should be_nil
      end

      it "stops at a sanitizer in the block" do
        origin_of(%q(sink(params["q"]?.try { |q| HTML.escape(q) })), sanitizers: %w[HTML.escape]).should be_nil
        origin_of(%q(sink(params["names"].map { |n| Process.quote(n) }.join(" "))), sanitizers: %w[Process.quote]).should be_nil
      end

      %w[try map map! map_with_index map_with_index! compact_map flat_map join].each do |name|
        it "follows the receiver of #{name} when the block returns its parameter" do
          origin_of("sink(params[\"ids\"].#{name} { |id| id })").should eq "params[\"ids\"]"
          origin_of("sink(params[\"ids\"].#{name}(&.strip))").should eq "params[\"ids\"]"
        end
      end

      it "follows a parameter that the block puts into another value" do
        origin_of(%q(sink(params["ids"].map { |id| "'#{id}'" }.join(",")))).should eq %q(params["ids"])
        origin_of(%q(sink(params["ids"].join(",") { |id| "'#{id}'" }))).should eq %q(params["ids"])
        origin_of(%q(sink(params["ids"].flat_map { |id| [id, "x"] }))).should eq %q(params["ids"])
        origin_of(%q(sink(params["ids"].map_with_index { |id, i| "#{i}#{id}" }))).should eq %q(params["ids"])
        origin_of(%q(sink(params["ids"].compact_map { |id| id unless id.empty? }))).should eq %q(params["ids"])
      end

      it "follows a parameter in a range and in a generic type" do
        origin_of(%q(sink(params["day"]?.try { |day| (day..day) }))).should eq %q(params["day"]?)
        origin_of(%q(sink(params["day"]?.try { |day| (..day) }))).should eq %q(params["day"]?)
        origin_of(%q(sink(params["ids"]?.try { |ids| Array(String).from_json(ids) }))).should eq %q(params["ids"]?)
        origin_of(%q(sink(params["page"]?.try { |page| page.to_i.clamp(1..100) }))).should be_nil
      end

      it "follows every parameter of the block" do
        origin_of(%q(sink(params.map { |key, value| "#{key}=#{value}" }))).should eq "params"
        origin_of(%q(sink(params.map { |key, value| key }))).should eq "params"
        origin_of(%q(sink(params.map { |key, value| value }))).should eq "params"
        origin_of(%q(sink(params["pairs"].map { |(a, b)| b }))).should eq %q(params["pairs"])
      end

      it "follows a parameter used in a nested block" do
        origin_of(%q(sink(params["ids"].map { |id| parts.map { |part| part + id } }))).should eq %q(params["ids"])
        origin_of(%q(sink(params["a"]?.try { |x| b.try { |y| x } }))).should eq %q(params["a"]?)
        origin_of(%q(sink(a.try { |x| params["b"]?.try { |y| x } }))).should be_nil
      end

      it "follows other data that the block returns" do
        origin_of(%q(prefix = params["prefix"]; sink(list.map { prefix }))).should eq %q(params["prefix"])
        origin_of(%q(sink(list.map(&.sub("x", params["y"]))))).should eq %q(params["y"])
      end

      it "follows the separator of a join with a block" do
        origin_of(%q(sink(list.join(params["sep"]) { "?" }))).should eq %q(params["sep"])
      end

      it "follows the receiver of a method that does not return the value of its block" do
        %w[select reject each tap sort_by].each do |name|
          origin_of("sink(params[\"ids\"].#{name} { |id| ok?(id) }.join(\",\"))").should eq "params[\"ids\"]"
        end
      end

      {
        "assigns a variable"           => %q(x = id.strip; x),
        "assigns with an operator"     => %q(@text += id; @text),
        "assigns several variables"    => %q(x, y = id, 1; x),
        "declares a variable"          => %q(x : String = id; x),
        "fills a buffer"               => %q(x = uninitialized UInt8[16]; id.to_slice.copy_to(x.to_slice); String.new(x.to_slice)),
        "assigns in a nested block"    => %q(parts.map { |part| x = part + id; x }),
        "reads a match"                => %q($1 if id =~ /(.*)/),
        "leaves with next"             => %q(next id if a; "?"),
        "leaves with break"            => %q(break id if a; "?"),
        "leaves with return"           => %q(return id if a; "?"),
        "yields"                       => %q(yield id),
        "calls a proc"                 => %q(->{ "'#{id}'" }.call),
        "holds a macro expression"     => %q({{ "id".id }}),
        "holds a macro condition"      => %q({% if flag?(:linux) %} id {% end %}),
        "holds a macro loop"           => %q({% for _ in [1] %} id {% end %}),
        "uses it in a block of a call" => %q(String.build { |io| io << id }),
      }.each do |action, body|
        it "follows the receiver when the block #{action}" do
          origin_of("def run\n  sink(params[\"ids\"].map { |id| #{body} })\nend").should eq "params[\"ids\"]"
        end
      end

      it "follows the receiver when there is no block to read" do
        origin_of(%q(sink(params["ids"].map(&->clean(String))))).should eq %q(params["ids"])
        origin_of(%q(sink(params["ids"].map(&block)))).should eq %q(params["ids"])
      end

      it "follows the receiver through a long chain of blocks" do
        chain = ".map { |id| \"'\#{id.strip}'\" }" * (Tracer::MAX_DEPTH // 2)
        origin_of("sink(params#{chain})").should eq "params"
      end

      it "follows the receiver once for all parameters of the block" do
        source = CountingSource.new("list")
        origin_of("sink(list#{".map { |a, b| {b, a} }" * 5})", [source] of TaintSource).should be_nil
        source.count.should eq 1
      end
    end

    describe "neutral methods" do
      %w[to_i to_i64 to_u32 to_f size bytesize count empty? nil? hexdigest hexstring hash].each do |name|
        it "stops at #{name}" do
          origin_of("sink(params[\"a\"].#{name})").should be_nil
        end
      end

      %w[as_i as_i? as_i64 as_i64? as_f as_f? as_f32 as_f32? as_bool as_bool?].each do |name|
        it "stops at #{name}" do
          origin_of("sink(JSON.parse(params[\"a\"])[\"b\"].#{name})").should be_nil
        end
      end

      %w[as_s as_s? as_a as_h].each do |name|
        it "does not stop at #{name}" do
          origin_of("sink(JSON.parse(params[\"a\"])[\"b\"].#{name})").should eq "params[\"a\"]"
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
        visit_flow("sink(params[\"a\"].to_i)\nsink(params[\"a\"].size)") do |node, scope|
          next unless node.is_a?(Crystal::Call) && node.name == "sink"

          result = tracer.origin(node.args.first, scope)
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

      it "follows the ends of a range" do
        origin_of("sink(params[\"a\"]..\"b\")").should eq "params[\"a\"]"
        origin_of("sink(\"a\"..params[\"b\"])").should eq "params[\"b\"]"
        origin_of("sink(1..2)").should be_nil
      end

      it "follows a value whose instance variable is read" do
        origin_of("sink(params[\"a\"].@value)").should eq "params[\"a\"]"
        origin_of("sink(params[\"a\"].try(&.@value))").should eq "params[\"a\"]"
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
        visit_flow("sink(base / params[\"x\"])") do |node, scope|
          next unless node.is_a?(Crystal::Call) && node.name == "sink"

          tracer.origin(node.args.first, scope).try(&.to_s).should eq "params[\"x\"]"
        end
      end

      it "ignores arguments of other methods by default" do
        origin_of("sink(base / params[\"x\"])").should be_nil
      end
    end
  end
end
