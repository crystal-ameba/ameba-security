require "../../../spec_helper"
require "file_utils"

module Ameba::Rule::Security
  class BaseSpecRule < Base
    properties do
      since_version "0.1.0"
      description "Reports calls named by confidence"
      min_confidence :high, as: Confidence
    end

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      confidence = {"low" => Confidence::Low, "medium" => Confidence::Medium, "high" => Confidence::High}[node.name]?
      report(source, node, "Found #{node.name}", confidence) if confidence
    end
  end

  class BasePositionSpecRule < Base
    POSITION = {1, 5}

    properties do
      since_version "0.1.0"
      description "Reports a fixed position at medium confidence"
      min_confidence :high, as: Confidence
    end

    protected def examine(source : Source) : Nil
      report(source, POSITION, "Found position", Confidence::Medium)
    end
  end

  class BaseTracedSpecRule < Base
    TRACER = Flow::Tracer.new([Flow::RequestSource.new] of Flow::TaintSource)

    properties do
      since_version "0.1.0"
      description "Reports request data passed to sink"
      min_confidence :high, as: Confidence
    end

    def test(source, node : Crystal::Call, frame : Flow::Frame)
      return unless node.name == "sink"

      value = node.args.first?
      confidence = traced_confidence(TRACER, value, frame) if value
      report(source, node, "Found #{confidence.to_s.downcase}", confidence) if confidence
    end
  end

  describe BaseTracedSpecRule do
    it "gives a direct origin the given confidence and an indirect one a level less" do
      rule = BaseTracedSpecRule.from_yaml("MinConfidence: Low")
      expect_issue rule, <<-CRYSTAL
        sink(params["x"])
        # ^^^^^^^^^^^^^^^ error: Found high
        sink(helper(params["x"]))
        # ^^^^^^^^^^^^^^^^^^^^^^^ error: Found medium
        sink(TABLE[params["x"]])
        sink("a")
        CRYSTAL
    end

    it "does not report an indirect origin by default" do
      expect_issue BaseTracedSpecRule.new, <<-CRYSTAL
        sink(params["x"])
        # ^^^^^^^^^^^^^^^ error: Found high
        sink(helper(params["x"]))
        CRYSTAL
    end
  end

  describe BasePositionSpecRule do
    it "reports a position when its confidence is shown" do
      rule = BasePositionSpecRule.from_yaml("MinConfidence: Medium")
      expect_issue rule, <<-CRYSTAL
        x = medium
          # ^ error: Found position
        CRYSTAL
    end

    it "does not report a position below the minimum confidence" do
      expect_no_issues BasePositionSpecRule.new, "x = medium"
    end
  end

  describe "audit rules" do
    {
      Ameba::Security::Confidence::Medium => [
        CookieWithoutSecurityFlags, RegexInterpolation, StaticFileHandlerListing, UnanchoredHostRegex,
        UnboundedRequestBodyRead, UnboundedWireAllocation, UnscopedRecordLookup,
      ],
      Ameba::Security::Confidence::Low => [HttpClientWithoutTimeouts, PredictableTempFile, SecretFileDefaultPermissions],
    }.each do |level, rules|
      it "turns off #{rules.join(", ", &.rule_name)} by default and reports them from #{level}" do
        rules.each do |rule|
          default = rule.new
          default.enabled?.should be_false
          default.min_confidence.should eq level
        end
      end
    end

    it "takes the enabled state and the level from the configuration" do
      rule = CookieWithoutSecurityFlags.from_yaml("Enabled: true\nMinConfidence: High")
      rule.enabled?.should be_true
      rule.min_confidence.should eq Ameba::Security::Confidence::High
    end
  end

  describe "rules below the accuracy bar" do
    it "turns them off by default and reports them from high" do
      [
        EcrUnescapedOutput, HtmlStringInterpolation, JwtUnverifiedDecode,
        ResponseHeaderInjection, SecretEnvFallback, TlsVerificationDisabled,
      ].each do |rule|
        default = rule.new
        default.enabled?.should be_false
        default.min_confidence.should eq Ameba::Security::Confidence::High
      end
    end
  end

  describe BaseSpecRule do
    subject = BaseSpecRule.new

    it "is not registered when abstract" do
      Ameba::Rule.rules.should_not contain(Base)
      Ameba::Rule.rules.should contain(BaseSpecRule)
    end

    it "belongs to the Security group" do
      subject.group.should eq "Security"
      subject.name.should eq "Security/BaseSpecRule"
    end

    it "has the warning severity by default" do
      subject.severity.should eq Ameba::Severity::Warning
    end

    it "links every rule file from the documentation of its rule" do
      repository = "https://github.com/crystal-ameba/ameba-security/blob/main/"
      links = Ameba::Rule.rules.map(&.documentation_url)
      rule_files = Dir.glob("src/ameba-security/rule/security/*.cr").reject(&.ends_with?("/base.cr"))

      rule_files.should_not be_empty
      rule_files.each { |path| links.should contain(repository + path) }
    end

    it "reports only high confidence findings by default" do
      subject.min_confidence.should eq Ameba::Security::Confidence::High
      expect_issue subject, <<-CRYSTAL
        x = low
        x = medium
        x = high
          # ^^^^ error: Found high
        CRYSTAL
    end

    it "reports medium and high findings with MinConfidence: Medium" do
      rule = BaseSpecRule.from_yaml("MinConfidence: Medium")
      expect_issue rule, <<-CRYSTAL
        x = low
        x = medium
          # ^^^^^^ error: Found medium
        x = high
          # ^^^^ error: Found high
        CRYSTAL
    end

    it "reports everything with MinConfidence: Low" do
      rule = BaseSpecRule.from_yaml("MinConfidence: Low")
      expect_issue rule, <<-CRYSTAL
        x = low
          # ^^^ error: Found low
        x = medium
          # ^^^^^^ error: Found medium
        x = high
          # ^^^^ error: Found high
        CRYSTAL
    end

    it "skips spec files" do
      expect_no_issues subject, "x = high", path: "src/thing_spec.cr"
    end

    {
      "app_spec.cr",
      "spec/support/helper.cr",
      "test/fixtures/app.cr",
      "tests/fixtures/app.cr",
      "e2e/app.cr",
      "example/server.cr",
      "sample/client.cr",
      "benchmark/parse.cr",
      "examples/server.cr",
      "samples/client.cr",
      "bench/parse.cr",
      "benchmarks/parse.cr",
      "packages/api/spec/support/helper.cr",
      File.join(Dir.current, "spec/support/helper.cr"),
    }.each do |path|
      it "skips #{path}" do
        expect_no_issues subject, "x = high", path: path
      end
    end

    {
      "src/app.cr",
      "src/spec/dsl.cr",
      "src/examples/demo.cr",
      "src/testing/helper.cr",
      "specs/helper.cr",
      File.join(Dir.current, "src/app.cr"),
      File.join(Dir.current, "..", "other", "src", "app.cr"),
    }.each do |path|
      it "inspects #{path}" do
        expect_issue subject, <<-CRYSTAL, path: path
          x = high
            # ^^^^ error: Found high
          CRYSTAL
      end
    end

    it "judges an absolute project path by its folders below the working directory" do
      root = File.join(File.realpath(Dir.tempdir), "ameba-security-#{Random::Secure.hex(8)}", "examples", "proj")
      Dir.mkdir_p(File.join(root, "src"))
      begin
        path = File.join(root, "src/app.cr")
        source = Ameba::Source.new("x = high", path, path)
        Dir.cd(root) { subject.catch(source) }
        source.issues.size.should eq 1
      ensure
        FileUtils.rm_rf(File.dirname(File.dirname(root)))
      end
    end

    it "inspects other files" do
      expect_issue subject, <<-CRYSTAL, path: "src/thing.cr"
        x = high
          # ^^^^ error: Found high
        CRYSTAL
    end

    it "does not descend into macro code" do
      expect_no_issues subject, <<-CRYSTAL
        a = {{ high }}
        macro m
          x = high
        end
        {% if flag? %}
          x = high
        {% end %}
        CRYSTAL
    end

    it "reports a node once" do
      source = Ameba::Source.new("x = high", normalize: false)
      subject.catch(source)
      subject.catch(source)
      source.issues.size.should eq 1
    end
  end
end
