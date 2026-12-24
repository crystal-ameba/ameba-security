require "../../spec_helper"

private def type_of(code : String) : Crystal::ASTNode
  Crystal::Parser.parse("x : #{code}").as(Crystal::TypeDeclaration).declared_type
end

module Ameba::Security::Flow
  describe RequestTypes do
    describe ".text?" do
      ["String", "String?", "Array(String)", "Hash(String, String)", "String | Int32", "NamedTuple(url: String)"].each do |type|
        it "accepts #{type}" do
          RequestTypes.text?(type_of(type)).should be_true
        end
      end

      it "accepts a missing type" do
        RequestTypes.text?(nil).should be_true
      end

      ["Int32", "Bool", "UUID", "Time", "Upload", "Array(Int32)"].each do |type|
        it "rejects #{type}" do
          RequestTypes.text?(type_of(type)).should be_false
        end
      end
    end

    describe ".scalar?" do
      ["Int32", "UInt64", "Float64", "Bool", "UUID", "Time", "Int32?", "Array(Int32)", "::Int32"].each do |type|
        it "accepts #{type}" do
          RequestTypes.scalar?(type_of(type)).should be_true
        end
      end

      ["String", "Upload", "Array(Upload)", "Int32 | Upload"].each do |type|
        it "rejects #{type}" do
          RequestTypes.scalar?(type_of(type)).should be_false
        end
      end

      it "rejects a missing type" do
        RequestTypes.scalar?(nil).should be_false
      end
    end

    describe ".plain_scalar?" do
      ["Int32", "Bool", "Int32?", "Int32 | Bool"].each do |type|
        it "accepts #{type}" do
          RequestTypes.plain_scalar?(type_of(type)).should be_true
        end
      end

      ["String", "Array(Int32)", "Attribute(Int32)", "Attribute(Int32)?"].each do |type|
        it "rejects #{type}" do
          RequestTypes.plain_scalar?(type_of(type)).should be_false
        end
      end
    end
  end
end
