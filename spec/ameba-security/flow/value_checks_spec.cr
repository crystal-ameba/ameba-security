require "../../spec_helper"

private def checks_for(code : String, plain : Bool = true, &block : Flow::ValueChecks, Crystal::ASTNode, Ameba::AST::Scope -> T) : T? forall T
  ast = Crystal::Parser.parse(code)
  result = nil
  Flow::Visitor.new(ast) do |node, scope|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    checks = plain ? Flow::ValueChecks.new(ast) : Flow::ValueChecks.new(ast) { |form| ["#{form}.host"] }
    result = block.call(checks, node.args.first, scope)
  end
  result
end

private def seeds_of(code : String) : Array(String)?
  checks_for(code) { |checks, value, scope| checks.seeds(value, scope).to_a }
end

private def checked?(code : String, plain : Bool = true) : Bool?
  checks_for(code, plain) { |checks, value, scope| checks.checked?(checks.seeds(value, scope)) }
end

module Ameba::Security::Flow
  describe ValueChecks do
    describe "#seeds" do
      it "holds the text of the value" do
        seeds_of("sink(foo.bar)").should eq ["foo.bar"]
      end

      it "adds the text of every value assigned to a local variable" do
        seeds_of("x = a\nx = b.c\nsink(x)").should eq %w[x a b.c]
      end

      it "adds nothing for a variable without assignments" do
        seeds_of("sink(x)").should eq %w[x]
      end
    end

    describe "#checked?" do
      it "finds each check method on the value" do
        ValueChecks::CHECK_METHODS.each do |method|
          call = method.matches?(/\A\w+[?!]?\z/) ? "x.#{method}(1)" : "x #{method} 1"
          checked?("x = foo\n#{call}\nsink(x)").should be_true
        end
      end

      it "finds the value as an argument of a check" do
        checked?("x = foo\nALLOWED.includes?(x)\nsink(x)").should be_true
      end

      it "reports false without a check" do
        checked?("x = foo\nx.bar\nsink(x)").should be_false
      end

      it "ignores a check of another value" do
        checked?("x = foo\ny.includes?(other)\nsink(x)").should be_false
      end

      it "follows assignments of a checked value" do
        checked?("x = foo\ny = x\nALLOWED.includes?(y)\nsink(x)").should be_true
      end

      it "follows the left side of an or assignment" do
        checked?("x = foo\ny = x || \"a\"\nALLOWED.includes?(y)\nsink(x)").should be_true
      end

      it "follows one assignment per round for eight rounds" do
        chain = (1..8).to_a.reverse.map { |index| "v#{index} = #{index == 1 ? "x" : "v#{index - 1}"}\n" }.join
        checked?("x = foo\n#{chain}ALLOWED.includes?(v8)\nsink(x)").should be_true
      end

      it "stops after eight rounds" do
        chain = (1..9).to_a.reverse.map { |index| "v#{index} = #{index == 1 ? "x" : "v#{index - 1}"}\n" }.join
        checked?("x = foo\n#{chain}ALLOWED.includes?(v9)\nsink(x)").should be_false
      end

      it "derives nothing without a block" do
        checked?("x = foo\nALLOWED.includes?(x.host)\nsink(x)").should be_false
      end

      it "adds the forms of the derive block" do
        checked?("x = foo\nALLOWED.includes?(x.host)\nsink(x)", plain: false).should be_true
      end

      it "derives again from the targets that were added" do
        checked?("x = foo\nh = x.host\nALLOWED.includes?(h.host)\nsink(x)", plain: false).should be_true
      end
    end
  end
end
