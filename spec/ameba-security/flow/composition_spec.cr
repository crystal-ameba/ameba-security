require "../../spec_helper"

module Ameba::Security::Flow
  private def self.parse(code : String) : Crystal::ASTNode
    Crystal::Parser.parse(code)
  end

  private def self.names(nodes : Array(Crystal::ASTNode)) : Array(String)
    nodes.map(&.to_s)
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
end
