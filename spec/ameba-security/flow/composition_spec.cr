require "../../spec_helper"

module Ameba::Security::Flow
  private def self.parse(code : String) : Crystal::ASTNode
    Crystal::Parser.parse(code)
  end

  private def self.names(nodes : Array(Crystal::ASTNode)) : Array(String)
    nodes.map(&.to_s)
  end

  private def self.opened_at_sink(code : String) : Array(String)
    result = Array(String).new
    visit_flow(code) do |node, frame|
      next unless node.is_a?(Crystal::Call) && node.name == "sink"

      result = names(Flow.opened_pieces(node.args.first, frame).map(&.first))
    end
    result
  end

  describe ".concatenation?" do
    it "accepts a plus call with a receiver and one argument" do
      Flow.concatenation?(parse("a + b")).should be_true
      Flow.concatenation?(parse("\"a\" + b + c")).should be_true
    end

    it "rejects a plus call without a receiver" do
      Flow.concatenation?(parse("+(a)")).should be_false
    end

    it "rejects a plus call with two arguments" do
      Flow.concatenation?(parse("a.+(b, c)")).should be_false
    end

    it "rejects other nodes" do
      Flow.concatenation?(parse("a - b")).should be_false
      Flow.concatenation?(parse("\"a \#{b}\"")).should be_false
      Flow.concatenation?(parse("a")).should be_false
    end
  end

  describe ".composed?" do
    it "accepts interpolation and concatenation" do
      Flow.composed?(parse("\"a \#{b}\"")).should be_true
      Flow.composed?(parse("a + b")).should be_true
    end

    it "rejects other nodes" do
      Flow.composed?(parse("\"a\"")).should be_false
      Flow.composed?(parse("a.b")).should be_false
      Flow.composed?(parse("+(a)")).should be_false
    end
  end

  describe ".pieces" do
    it "returns the node itself for a plain node" do
      names(Flow.pieces(parse("foo"))).should eq ["foo"]
      names(Flow.pieces(parse("a.b"))).should eq ["a.b"]
    end

    it "returns the parts of an interpolation" do
      names(Flow.pieces(parse("\"a \#{b} c \#{d}\""))).should eq ["\"a \"", "b", "\" c \"", "d"]
    end

    it "returns the parts of a concatenation" do
      names(Flow.pieces(parse("\"a\" + b + c"))).should eq ["\"a\"", "b", "c"]
    end

    it "flattens nested interpolations and concatenations" do
      names(Flow.pieces(parse("\"a \#{b + \"c\"} \#{\"d \#{e}\"}\""))).should eq ["\"a \"", "b", "\"c\"", "\" \"", "\"d \"", "e"]
      names(Flow.pieces(parse("\"a\" + \"b \#{c}\" + d + e"))).should eq ["\"a\"", "\"b \"", "c", "d", "e"]
    end

    it "keeps a plus call that is not a concatenation as one piece" do
      names(Flow.pieces(parse("a.+(b, c)"))).should eq ["a.+(b, c)"]
    end
  end

  describe ".opened_pieces" do
    it "opens constants and locals with one value" do
      opened_at_sink("BASE = \"a\"\nx = \"\#{BASE}b\"\nsink(\"\#{x}c\")").should eq ["\"a\"", "\"b\"", "\"c\""]
    end

    it "keeps a local with several values and an unknown name" do
      opened_at_sink("x = \"a\"\nx = \"b\" if y\nsink(\"\#{x}\#{z}\")").should eq ["x", "z"]
    end

    it "opens a parameter only after it was overwritten" do
      opened_at_sink("def run(x)\n  x = \"a\"\n  sink(\"\#{x}b\")\nend").should eq ["\"a\"", "\"b\""]
      opened_at_sink("def run(x)\n  x = \"a\" if y\n  sink(\"\#{x}b\")\nend").should eq ["x", "\"b\""]
    end

    it "stops at a constant that holds itself" do
      opened_at_sink("BASE = \"\#{BASE}a\"\nsink(BASE)").last.should eq "\"a\""
    end

    it "opens three names inside each other, whatever they hold" do
      names = "a = \"1\"\nb = \"\#{a}2\"\nc = \"\#{b}3\"\nd = \"\#{c}4\"\n"
      opened_at_sink("#{names}sink(c)").should eq ["\"1\"", "\"2\"", "\"3\""]
      opened_at_sink("#{names}sink(d)").should eq ["a", "\"2\"", "\"3\"", "\"4\""]
    end

    it "does not count the parts of a long concatenation as names" do
      opened_at_sink("x = \"a\"\nsink(x + b + c + d + e + f + g + h + i)").first.should eq "\"a\""
    end

    it "puts each argument of a format at its place" do
      opened_at_sink("sink(\"a/%s/%05.2f.txt\" % [b, c])").should eq ["\"a/\"", "b", "\"/\"", "c", "\".txt\""]
      opened_at_sink("sink(sprintf(\"a %s %-d.\", b, c + d))").should eq ["\"a \"", "b", "\" \"", "c", "d", "\".\""]
    end

    it "reads a format inside another text" do
      opened_at_sink("sink(\"a\#{\"b%sc\" % d}\" + \"e%sf\" % g)").should eq ["\"a\"", "\"b\"", "d", "\"c\"", "\"e\"", "g", "\"f\""]
      opened_at_sink("x = \"a%sb\" % \"\#{c}d\"\nsink(x)").should eq ["\"a\"", "c", "\"d\"", "\"b\""]
    end

    it "reads a format that is not valid UTF-8" do
      opened_at_sink("sink(\"\\xE9%s\" % b)").should eq ["\"\uFFFD\"", "b", "\"\""]
    end

    it "keeps the arguments in one piece at the first field when their places are not known" do
      opened_at_sink("sink(\"a %{b} c\" % {b: d})").should eq ["\"a \"", "{ {b: d} }", "\"%{b} c\""]
      opened_at_sink("sink(\"a %<b>s c\" % {\"b\" => d})").should eq ["\"a \"", "{ {\"b\" => d} }", "\"%<b>s c\""]
      opened_at_sink("sink(\"a %% %s c\" % b)").should eq ["\"a \"", "{b}", "\"%% %s c\""]
      opened_at_sink("sink(\"a %*d c\" % [b, d])").should eq ["\"a \"", "{[b, d]}", "\"%*d c\""]
      opened_at_sink("sink(\"a %2$s %1$s c\" % [b, d])").should eq ["\"a \"", "{[b, d]}", "\"%2$s %1$s c\""]
      opened_at_sink("sink(\"a %s %s\" % b)").should eq ["\"a \"", "{b}", "\"%s %s\""]
      opened_at_sink("sink(sprintf(\"a %s\", b, d))").should eq ["\"a \"", "{b, d}", "\"%s\""]
    end
  end

  describe ".text" do
    it "joins the literals and marks every other piece" do
      Flow.text(Flow.pieces(parse("\"a\\n\#{b}c\""))).should eq "a\n\0c"
    end

    it "replaces bytes that are not valid UTF-8" do
      Flow.text(Flow.pieces(parse("\"\\x89a\""))).should eq "\uFFFDa"
    end
  end

  describe ".argument_values" do
    it "returns the positional and the named arguments" do
      names(Flow.argument_values(parse("foo(a, b: c)").as(Crystal::Call))).should eq ["a", "c"]
      Flow.argument_values(parse("foo").as(Crystal::Call)).should be_empty
    end
  end
end
