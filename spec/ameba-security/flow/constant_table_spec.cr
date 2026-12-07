require "../../spec_helper"

private def table_of(code : String) : Flow::ConstantTable
  Flow::ConstantTable.deferred(Crystal::Parser.parse(code))
end

private def resolved(code : String, expression : String) : String
  table_of(code).resolve(Crystal::Parser.parse(expression)).to_s
end

module Ameba::Security::Flow
  describe ConstantTable do
    it "resolves a constant to its value" do
      resolved("A = \"aes\"", "A").should eq "\"aes\""
      resolved("COST = 4", "COST").should eq "4"
    end

    it "resolves a shorter path to a constant of a namespace" do
      resolved("module M\n  A = 1\nend", "A").should eq "1"
      resolved("module M\n  A = 1\nend", "M::A").should eq "1"
    end

    it "does not resolve a longer path by its last name" do
      resolved("A = 1", "Other::A").should eq "Other::A"
    end

    it "records values of any kind" do
      resolved("A = Foo.new(safe: true)", "A").should eq "Foo.new(safe: true)"
    end

    it "lets a later assignment replace an earlier one" do
      resolved("A = 1\nA = 2", "A").should eq "2"
    end

    it "returns the node itself for an unknown constant" do
      resolved("A = 1", "B").should eq "B"
    end

    it "returns the node itself when it is not a path" do
      resolved("A = 1", "\"x\"").should eq "\"x\""
      resolved("A = 1", "a").should eq "a"
    end

    it "ignores assignments to variables" do
      resolved("a = 1", "a").should eq "a"
    end

    it "returns the same node object when nothing resolves" do
      node = Crystal::Parser.parse("B")
      table_of("A = 1").resolve(node).should be node
    end
  end
end

module Ameba::Security::Flow
  describe ConstantTable do
    describe "#canonical" do
      it "follows an alias and a constant that holds a path" do
        table = Flow::ConstantTable.deferred(Crystal::Parser.parse("alias A = Some::Type\nB = A"))
        table.canonical(Crystal::Parser.parse("A")).should eq %w[Some Type]
        table.canonical(Crystal::Parser.parse("B")).should eq %w[Some Type]
      end

      it "follows the first segment of a longer path" do
        table = Flow::ConstantTable.deferred(Crystal::Parser.parse("alias A = Some::Type"))
        table.canonical(Crystal::Parser.parse("A::Inner")).should eq %w[Some Type Inner]
      end

      it "stops on a cycle" do
        table = Flow::ConstantTable.deferred(Crystal::Parser.parse("alias A = B\nalias B = A"))
        table.canonical(Crystal::Parser.parse("A")).should_not be_nil
      end

      it "stops after a number of hops" do
        code = (0..12).map { |index| "alias T#{index} = T#{index + 1}" }.join("\n")
        table = Flow::ConstantTable.deferred(Crystal::Parser.parse(code))
        table.canonical(Crystal::Parser.parse("T0")).should eq ["T#{ConstantTable::MAX_HOPS}"]
      end

      it "returns nil for a node that is not a path" do
        Flow::ConstantTable.empty.canonical(Crystal::Parser.parse("a")).should be_nil
      end
    end

    describe "#named?" do
      table = Flow::ConstantTable.deferred(Crystal::Parser.parse("alias Client = HTTP::Client"))

      it "matches the exact name, with or without a leading ::" do
        table.named?(Crystal::Parser.parse("HTTP::Client"), "HTTP::Client").should be_true
        table.named?(Crystal::Parser.parse("::HTTP::Client"), "::HTTP::Client").should be_true
        table.named?(Crystal::Parser.parse("::HTTP::Client"), "HTTP::Client").should be_true
      end

      it "matches an alias" do
        table.named?(Crystal::Parser.parse("Client"), "HTTP::Client").should be_true
      end

      it "does not match by the last segment" do
        table.named?(Crystal::Parser.parse("Other::HTTP::Client"), "HTTP::Client").should be_false
        table.named?(Crystal::Parser.parse("Client"), "Client").should be_true
        table.named?(Crystal::Parser.parse("Other::Client"), "HTTP::Client").should be_false
      end
    end

    it "is lazy and collects once when built with deferred" do
      table = Flow::ConstantTable.deferred(Crystal::Parser.parse("A = 1"))
      table.resolve(Crystal::Parser.parse("A")).to_s.should eq "1"
    end
  end
end

describe "Flow.constant_named?" do
  it "answers for a node, a name and a frame" do
    result = nil
    visit_flow("alias C = HTTP::Client\nsink(C, Other::C, HTTP::Client)") do |node, frame|
      next unless node.is_a?(Crystal::Call) && node.name == "sink"

      result = node.args.map { |argument| Flow.constant_named?(argument, "HTTP::Client", frame) }
    end
    result.should eq [true, false, true]
  end
end
