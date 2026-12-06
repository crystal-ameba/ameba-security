require "../../spec_helper"

private def call(code : String) : Crystal::Call
  Crystal::Parser.parse(code).as(Crystal::Call)
end

module Ameba::Security::Flow
  describe CallPattern do
    describe "constant receiver" do
      pattern = CallPattern.parse("Process.quote")

      it "matches a call on the constant" do
        pattern.matches?(call("Process.quote(x)")).should be_true
      end

      it "matches a global constant" do
        pattern.matches?(call("::Process.quote(x)")).should be_true
      end

      it "does not match by trailing path segments" do
        CallPattern.parse("HMAC.hexdigest").matches?(call("OpenSSL::HMAC.hexdigest(a, b)")).should be_false
        pattern.matches?(call("Other::Process.quote(x)")).should be_false
      end

      it "matches a nested pattern" do
        CallPattern.parse("OpenSSL::HMAC.hexdigest").matches?(call("::OpenSSL::HMAC.hexdigest(a)")).should be_true
      end

      it "does not match another name" do
        pattern.matches?(call("Process.run(x)")).should be_false
      end

      it "does not match another constant" do
        pattern.matches?(call("Other.quote(x)")).should be_false
      end

      it "does not match a partial constant name" do
        CallPattern.parse("MAC.hexdigest").matches?(call("HMAC.hexdigest(a)")).should be_false
      end

      it "does not match a shorter path" do
        CallPattern.parse("OpenSSL::HMAC.hexdigest").matches?(call("HMAC.hexdigest(a)")).should be_false
      end

      it "does not match a call without receiver" do
        pattern.matches?(call("quote(x)")).should be_false
      end

      it "does not match a call on a variable" do
        pattern.matches?(call("process.quote(x)")).should be_false
      end
    end

    describe "any receiver" do
      pattern = CallPattern.parse("#to_i")

      it "matches any receiver" do
        pattern.matches?(call("x.to_i")).should be_true
        pattern.matches?(call("Foo.to_i")).should be_true
      end

      it "matches a call without receiver" do
        pattern.matches?(call("to_i")).should be_true
      end

      it "does not match another name" do
        pattern.matches?(call("x.to_s")).should be_false
      end
    end

    describe "no receiver" do
      pattern = CallPattern.parse("system")

      it "matches a call without receiver" do
        pattern.matches?(call("system(x)")).should be_true
      end

      it "does not match a call with receiver" do
        pattern.matches?(call("Foo.system(x)")).should be_false
        pattern.matches?(call("x.system")).should be_false
      end
    end

    it "does not match other nodes" do
      CallPattern.parse("system").matches?(Crystal::Parser.parse("1")).should be_false
    end
  end

  describe ".from_config" do
    it "matches a bare name with a receiver" do
      CallPatternSet.from_config(%w[escape]).matches?(call("x.escape")).should be_true
    end

    it "matches a bare name without a receiver" do
      CallPatternSet.from_config(%w[escape]).matches?(call("escape(x)")).should be_true
    end

    it "keeps Type.name strict" do
      set = CallPatternSet.from_config(%w[Shell.escape])
      set.matches?(call("Shell.escape(x)")).should be_true
      set.matches?(call("x.escape")).should be_false
      set.matches?(call("escape(x)")).should be_false
    end

    it "keeps the hash form for any receiver" do
      CallPatternSet.from_config(%w[#escape]).matches?(call("x.escape")).should be_true
    end

    it "keeps a bare builtin name receiver-less" do
      set = CallPatternSet.from_config(Array(String).new, %w[system])
      set.matches?(call("system(x)")).should be_true
      set.matches?(call("x.system")).should be_false
    end
  end

  describe CallPatternSet do
    set = CallPatternSet.new(%w[Process.quote #to_i system])

    it "matches when any pattern matches" do
      set.matches?(call("Process.quote(x)")).should be_true
      set.matches?(call("x.to_i")).should be_true
      set.matches?(call("system(x)")).should be_true
    end

    it "does not match otherwise" do
      set.matches?(call("x.to_s")).should be_false
    end

    it "is empty by default" do
      CallPatternSet.new.matches?(call("system(x)")).should be_false
    end
  end
end

module Ameba::Security::Flow
  describe CallPattern do
    describe "alias of the file" do
      pattern = CallPattern.parse("HTTP::Client.get")

      it "matches an aliased receiver when given the frame" do
        result = nil
        visit_flow("alias Web = HTTP::Client\nsink(Web.get(\"x\"), Other::Web.get(\"x\"), HTTP::Client.get(\"x\"))") do |node, frame|
          next unless node.is_a?(Crystal::Call) && node.name == "sink"

          result = node.args.map { |argument| pattern.matches?(argument, frame) }
        end
        result.should eq [true, false, true]
      end

      it "matches an aliased receiver through a pattern set" do
        set = CallPatternSet.new(%w[HTTP::Client.get])
        matched = false
        visit_flow("Web = HTTP::Client\nWeb.get(\"x\")") do |node, frame|
          matched = set.matches?(node, frame) if node.is_a?(Crystal::Call) && node.name == "get"
        end
        matched.should be_true
      end

      it "does not use aliases without a frame" do
        pattern.matches?(call("Web.get(x)")).should be_false
      end
    end
  end
end
