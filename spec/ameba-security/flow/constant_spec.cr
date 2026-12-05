require "../../spec_helper"

module Ameba::Security::Flow
  describe ".constant?" do
    it "accepts literals" do
      ["\"a\"", "1", "1.5", "'a'", "true", "nil", ":a", "A", "A::B"].each do |code|
        constant_arg?("sink(#{code})").should be_true
      end
    end

    it "accepts interpolation and concatenation of constants" do
      constant_arg?("sink(\"a \#{1} \#{A}\")").should be_true
      constant_arg?("sink(\"a\" + \"b\" + A)").should be_true
    end

    it "rejects interpolation and concatenation with other pieces" do
      constant_arg?("sink(\"a \#{foo}\")").should be_false
      constant_arg?("sink(\"a\" + foo)").should be_false
    end

    it "accepts arrays and tuples of constants" do
      constant_arg?("sink([\"a\", 1])").should be_true
      constant_arg?("sink({\"a\", 1})").should be_true
      constant_arg?("sink([\"a\", foo])").should be_false
    end

    it "accepts branches that are all constant" do
      constant_arg?("sink(foo ? \"a\" : \"b\")").should be_true
      constant_arg?("sink(if foo\n  \"a\"\nend)").should be_true
      constant_arg?("sink(unless foo\n  \"a\"\nelse\n  \"b\"\nend)").should be_true
      constant_arg?("sink(case foo\nwhen 1\n  \"a\"\nelse\n  \"b\"\nend)").should be_true
      constant_arg?("sink(foo || \"a\")").should be_false
      constant_arg?("sink(\"a\" || \"b\")").should be_true
      constant_arg?("sink(\"a\" && \"b\")").should be_true
    end

    it "rejects branches with a non-constant branch" do
      constant_arg?("sink(foo ? \"a\" : bar)").should be_false
      constant_arg?("sink(case foo\nwhen 1\n  \"a\"\nelse\n  bar\nend)").should be_false
    end

    it "rejects calls, instance variables and unbound names" do
      constant_arg?("sink(foo.bar)").should be_false
      constant_arg?("sink(foo(1))").should be_false
      constant_arg?("sink(@a)").should be_false
      constant_arg?("sink(a)").should be_false
    end

    it "rejects parameters" do
      constant_arg?("def run(a)\n  sink(a)\nend").should be_false
      constant_arg?("[1].each { |a| sink(a) }").should be_false
    end

    describe "locals" do
      it "accepts a local whose assignments are all constant" do
        constant_arg?("a = \"x\"\na = \"y\" + A\nsink(a)").should be_true
      end

      it "rejects a local with a non-constant assignment" do
        constant_arg?("a = \"x\"\na = foo\nsink(a)").should be_false
      end

      it "only knows assignments seen so far" do
        constant_arg?("a = \"x\"\nsink(a)\na = foo").should be_true
      end

      it "resolves assignments in their own frame" do
        constant_arg?("a = \"\"\nitems.each { |i| a = i }\nsink(a)").should be_false
        constant_arg?("a = \"\"\nitems.each { a = \"x\" }\nsink(a)").should be_true
      end

      it "follows locals through locals" do
        constant_arg?("a = \"x\"\nb = \"\#{a}y\"\nsink(b)").should be_true
        constant_arg?("a = foo\nb = \"\#{a}y\"\nsink(b)").should be_false
      end

      it "survives cycles" do
        constant_arg?("a = \"x\"\na = a + \"y\"\nsink(a)").should be_true
        constant_arg?("a = \"x\"\nb = a\na = b + foo\nsink(a)").should be_false
      end

      it "stops at a depth limit" do
        chain = (1..Tracer::MAX_DEPTH + 10).map { |i| "v#{i} = v#{i - 1}" }.join('\n')
        constant_arg?("v0 = \"x\"\n#{chain}\nsink(v#{Tracer::MAX_DEPTH + 10})").should be_false
      end
    end
  end
end
