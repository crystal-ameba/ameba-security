require "../spec_helper"

module Ameba::Security
  describe ProductionPath do
    it "accepts folders below the source folder" do
      ProductionPath.production?(%w[src handlers]).should be_true
    end

    it "accepts folders that name nothing special" do
      ProductionPath.production?(%w[bin tools]).should be_true
      ProductionPath.production?(Array(String).new).should be_true
    end

    it "rejects test and sample folders" do
      %w[spec test tests e2e examples example samples sample bench benchmark benchmarks].each do |folder|
        ProductionPath.production?([folder, "support"]).should be_false
      end
    end

    it "accepts a test folder that sits below the source folder" do
      ProductionPath.production?(%w[src spec]).should be_true
    end

    it "rejects a source folder that sits below a test folder" do
      ProductionPath.production?(%w[spec src]).should be_false
    end

    it "matches whole folder names only" do
      ProductionPath.production?(%w[src specs]).should be_true
      ProductionPath.production?(%w[contest]).should be_true
    end
  end
end
