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

    it "rejects test, sample and script folders" do
      %w[spec test tests test_scripts e2e examples example samples sample demo demos scripts script bench benchmark benchmarks].each do |folder|
        ProductionPath.production?([folder, "support"]).should be_false
      end
    end

    it "accepts a test folder that sits below the source folder" do
      ProductionPath.production?(%w[src spec]).should be_true
    end

    it "rejects a source folder that sits below a test folder" do
      ProductionPath.production?(%w[spec src]).should be_false
    end

    it "tells whether a path can hold a test or sample folder" do
      ProductionPath.mentions_non_production?("/app/spec/models/user.cr").should be_true
      ProductionPath.mentions_non_production?("/contest/src/user.cr").should be_true
      ProductionPath.mentions_non_production?("/app/src/models/user.cr").should be_false
      ProductionPath.mentions_non_production?("/app/\xFF/user.cr").should be_true
    end

    it "tells a test file by the end of its name" do
      ProductionPath.test_file?("user_spec.cr").should be_true
      ProductionPath.test_file?("client_test.cr").should be_true
      ProductionPath.test_file?("test.cr").should be_false
      ProductionPath.test_file?("contest.cr").should be_false
    end

    it "matches whole folder names only" do
      ProductionPath.production?(%w[src specs]).should be_true
      ProductionPath.production?(%w[contest]).should be_true
    end
  end
end
