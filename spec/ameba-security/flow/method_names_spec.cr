require "../../spec_helper"

private def named(code : String) : Array(Flow::HelperMethod)
  definition = Crystal::Parser.parse(code).as(Crystal::Def)
  method = Flow::HelperMethod.new(definition.name, nil, "src/a.cr", false, [Flow::HelperParameter.new("x", "x", 0)], nil)
  method.places["x"] = Flow::HelperPlace.new("src/a.cr", 1, 1)
  [method]
end

module Ameba::Security::Flow
  describe MethodNames do
    it "finds a name as a whole word" do
      names = MethodNames.of(named("def find_user(x)\nend"))
      names.mentioned_in?("repo.find_user(1)").should be_true
      names.mentioned_in?("find_users(1)").should be_false
      names.mentioned_in?("my_find_user(1)").should be_false
    end

    it "finds a name with a mark through its stem" do
      MethodNames.of(named("def ready?(x)\nend")).mentioned_in?("job.ready?(1)").should be_true
      MethodNames.of(named("def label=(x)\nend")).mentioned_in?("box.label = 1").should be_true
    end

    it "finds every text when a name is an operator" do
      MethodNames.of(named("def <<(x)\nend")).mentioned_in?("nothing here").should be_true
    end

    it "finds no text when no method is dangerous" do
      MethodNames.new(Array(String).new).mentioned_in?("find_user").should be_false
    end
  end

  describe HelperOptions do
    it "matches every text without a hint" do
      HelperOptions.new.hint_matches?("anything").should be_true
    end

    it "matches the text against the hint" do
      options = HelperOptions.new(hint: /danger/)
      options.hint_matches?("a danger b").should be_true
      options.hint_matches?("safe").should be_false
    end

    describe "with a regex that gives up on a text" do
      exhausting = /\A(?:\w+\s?)+\z/
      text = "danger " * 20 + "!"

      it "takes the text for a match" do
        HelperOptions.new(hint: exhausting).hint_matches?(text).should be_true
      end

      it "takes the file for a candidate" do
        node_test = ->(node : Crystal::ASTNode) { node.is_a?(Crystal::StringLiteral) && node.value.matches?(exhausting) }
        HelperOptions.new(node_test: node_test).candidate_in?(Crystal::StringLiteral.new(text)).should be_true
      end
    end
  end
end
