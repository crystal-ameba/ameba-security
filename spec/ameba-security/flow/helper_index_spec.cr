require "../../spec_helper"

private def index_for(code : String, sanitizers : Array(String) = Array(String).new) : {Crystal::ASTNode, Flow::HelperIndex}
  ast = Crystal::Parser.parse(code)
  index = Flow::HelperIndex.new(ast, Flow::CallPatternSet.new(sanitizers)) do |node, _frame|
    dangerous = node.is_a?(Crystal::Call) && node.name == "danger" ? node.args.first? : nil
    [dangerous].compact
  end
  {ast, index}
end

private def dangerous(code : String, call_code : String, sanitizers : Array(String) = Array(String).new) : String?
  _, index = index_for(code, sanitizers)
  call = Crystal::Parser.parse(call_code).as(Crystal::Call)
  index.dangerous_argument(call).try(&.to_s)
end

module Ameba::Security::Flow
  describe HelperIndex do
    it "finds a parameter handed to the sink" do
      dangerous("def run(cmd)\n  danger(cmd)\nend", "run(\"a\")").should eq "\"a\""
    end

    it "finds a parameter reaching the sink through interpolation" do
      dangerous("def run(cmd)\n  danger(\"x \#{cmd}\")\nend", "run(1)").should eq "1"
    end

    it "finds a parameter reaching the sink through a local variable" do
      code = "def run(cmd)\n  line = \"x \#{cmd}\"\n  danger(line)\nend"
      dangerous(code, "run(2)").should eq "2"
    end

    it "finds a parameter in a block of the helper" do
      dangerous("def run(cmd)\n  [1].each { danger(cmd) }\nend", "run(3)").should eq "3"
    end

    it "returns the argument at the position of the parameter" do
      dangerous("def run(a, cmd)\n  danger(cmd)\nend", "run(1, 2)").should eq "2"
    end

    it "supports named arguments" do
      dangerous("def run(a, cmd)\n  danger(cmd)\nend", "run(a: 1, cmd: 2)").should eq "2"
    end

    it "supports calls on self" do
      dangerous("def run(cmd)\n  danger(cmd)\nend", "self.run(4)").should eq "4"
    end

    it "ignores parameters that do not reach the sink" do
      dangerous("def run(a, cmd)\n  danger(cmd)\nend", "run(1)").should be_nil
    end

    it "ignores helpers whose sink argument is a literal" do
      dangerous("def run(cmd)\n  danger(\"ls\")\nend", "run(1)").should be_nil
    end

    it "ignores neutral conversions of parameters" do
      dangerous("def run(n)\n  danger(n.to_i)\nend", "run(1)").should be_nil
    end

    it "ignores sanitized parameters" do
      code = "def run(cmd)\n  danger(clean(cmd))\nend"
      dangerous(code, "run(1)", %w[clean]).should be_nil
      dangerous(code, "run(1)").should be_nil
    end

    it "honours sanitizers" do
      code = "def run(cmd)\n  danger(Q.q(cmd))\nend"
      dangerous(code, "run(1)", %w[Q.q]).should be_nil
    end

    it "ignores calls with a receiver" do
      dangerous("def run(cmd)\n  danger(cmd)\nend", "other.run(1)").should be_nil
    end

    it "ignores unknown methods" do
      dangerous("def run(cmd)\n  danger(cmd)\nend", "other(1)").should be_nil
    end

    it "does not follow a second hop" do
      code = "def inner(cmd)\n  danger(cmd)\nend\ndef outer(x)\n  inner(x)\nend"
      dangerous(code, "outer(1)").should be_nil
      dangerous(code, "inner(1)").should eq "1"
    end

    it "handles overloads by checking every definition" do
      code = "def run(a)\n  danger(\"x\")\nend\ndef run(a, b)\n  danger(b)\nend"
      dangerous(code, "run(1, 2)").should eq "2"
    end

    it "does not follow a parameter after an overwrite with a value not derived from it" do
      dangerous("def run(cmd)\n  cmd = \"ls\"\n  danger(cmd)\nend", "run(1)").should be_nil
      dangerous("def run(cmd)\n  cmd = default_command\n  danger(cmd)\nend", "run(1)").should be_nil
      dangerous("def run(cmd)\n  cmd = \"ls\"\n  [1].each { danger(cmd) }\nend", "run(1)").should be_nil
    end

    it "follows a parameter after an overwrite with a value derived from it" do
      dangerous("def run(cmd)\n  cmd = cmd.strip\n  danger(cmd)\nend", "run(1)").should eq "1"
    end

    it "follows a parameter after a conditional overwrite" do
      dangerous("def run(cmd)\n  cmd = \"ls\" if quiet\n  danger(cmd)\nend", "run(1)").should eq "1"
      dangerous("def run(cmd)\n  if quiet\n    cmd = \"ls\"\n  end\n  danger(cmd)\nend", "run(1)").should eq "1"
      dangerous("def run(cmd)\n  [1].each { cmd = \"ls\" }\n  danger(cmd)\nend", "run(1)").should eq "1"
    end

    it "follows a parameter after an overwrite with ||=" do
      dangerous("def run(cmd)\n  cmd ||= \"ls\"\n  danger(cmd)\nend", "run(1)").should eq "1"
    end

    it "follows a parameter into a sink before its overwrite" do
      dangerous("def run(cmd)\n  danger(cmd)\n  cmd = \"ls\"\nend", "run(1)").should eq "1"
    end

    it "treats the right side of an overwrite as the parameter" do
      dangerous("def run(cmd)\n  cmd = danger(cmd.strip)\nend", "run(1)").should eq "1"
    end

    it "is empty by default" do
      HelperIndex.empty.dangerous_argument(Crystal::Parser.parse("run(1)").as(Crystal::Call)).should be_nil
    end
  end
end
