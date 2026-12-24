require "../../spec_helper"

module Ameba::Security::Flow
  describe SharedProject do
    it "gives the rules of one run the same project" do
      shared = SharedProject.new
      shared.for("one", "Security/A").should be(shared.for("one", "Security/B"))
    end

    it "gives a new project when a rule asks again" do
      shared = SharedProject.new
      first = shared.for("one", "Security/A")
      second = shared.for("one", "Security/A")
      second.should_not be(first)
      shared.for("one", "Security/B").should be(second)
    end

    it "gives a new project for another root" do
      shared = SharedProject.new
      first = shared.for("one", "Security/A")
      shared.for("two", "Security/B").should_not be(first)
      shared.for("two", "Security/C").root.should eq "two"
    end
  end
end
