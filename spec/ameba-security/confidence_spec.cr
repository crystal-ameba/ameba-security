require "../spec_helper"

module Ameba::Security
  describe Confidence do
    describe "#lower" do
      it "gives the level one step below" do
        Confidence::High.lower.should eq Confidence::Medium
        Confidence::Medium.lower.should eq Confidence::Low
      end

      it "gives nothing below the lowest level" do
        Confidence::Low.lower.should be_nil
      end
    end
  end
end
