require "../../spec_helper"

private def table_of(code : String) : Flow::ConstantTable
  Flow::ConstantTable.of(Crystal::Parser.parse(code))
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

    it "resolves by the last name of the path" do
      resolved("A = 1", "Other::A").should eq "1"
      resolved("module M\n  A = 1\nend", "A").should eq "1"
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
