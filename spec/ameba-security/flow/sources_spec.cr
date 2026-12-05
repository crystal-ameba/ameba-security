require "../../spec_helper"

private def request_source?(expression : String) : Bool
  origin_of("sink(#{expression})").nil? ? false : true
end

module Ameba::Security::Flow
  describe RequestSource do
    describe "parameter roots" do
      %w[params query_params route_params form_params cookies].each do |root|
        it "matches #{root} as a call, a local and an instance variable" do
          request_source?(root).should be_true
          request_source?("#{root}[\"id\"]").should be_true
          request_source?("@#{root}").should be_true
          origin_of("def run(#{root})\n  sink(#{root})\nend").should eq root
          origin_of("[1].each { |#{root}| sink(#{root}) }").should eq root
        end
      end

      it "does not match other names" do
        request_source?("param").should be_false
        request_source?("other.params").should be_false
      end

      it "does not match a call with arguments" do
        request_source?("params(1)").should be_false
      end
    end

    describe "locals" do
      it "is not a source when the local holds other data" do
        origin_of("params = {\"a\" => \"b\"}\nsink(params[\"a\"])").should be_nil
      end

      it "follows the assignment of the local" do
        origin_of("params = env.params.query\nsink(params[\"a\"])").should eq "env.params.query"
      end

      it "keeps unbound names, instance variables and receiverless calls" do
        origin_of("sink(params[\"a\"])").should eq "params[\"a\"]"
        origin_of("sink(@params[\"a\"])").should eq "@params[\"a\"]"
      end
    end

    describe "request roots" do
      %w[request req].each do |root|
        %w[params query_params query path resource headers cookies body form_params full_path hostname].each do |member|
          it "matches #{root}.#{member}" do
            request_source?("#{root}.#{member}").should be_true
          end
        end

        it "matches nested access on #{root}.headers" do
          request_source?("#{root}.headers[\"X-Id\"]").should be_true
          request_source?("@#{root}.headers[\"X-Id\"]").should be_true
        end

        it "does not match #{root} alone or other members" do
          request_source?(root).should be_false
          request_source?("#{root}.method").should be_false
        end
      end
    end

    describe "context roots" do
      %w[env context ctx].each do |root|
        it "matches #{root}.params" do
          request_source?("#{root}.params.url[\"id\"]").should be_true
        end

        it "matches #{root}.request members" do
          request_source?("#{root}.request.path").should be_true
          request_source?("#{root}.request.query").should be_true
        end

        %w[fetch_query_params fetch_path_params fetch_json_params fetch_body_params fetch_file_params].each do |name|
          it "matches #{root}.#{name}" do
            request_source?("#{root}.#{name}").should be_true
          end
        end

        it "matches #{root}.get_req_header" do
          request_source?("#{root}.get_req_header(\"X\")").should be_true
        end

        it "does not match other members" do
          request_source?("#{root}.response").should be_false
          request_source?("#{root}.request.method").should be_false
          request_source?("#{root}.request").should be_false
          request_source?(root).should be_false
        end
      end
    end
  end

  describe ParamSource do
    sources = [ParamSource.new("command")] of TaintSource

    it "matches the given parameter of the def" do
      origin_of("def run(command)\n  sink(command)\nend", sources).should eq "command"
    end

    it "matches inside blocks" do
      origin_of("def run(command)\n  [1].each { sink(command) }\nend", sources).should eq "command"
    end

    it "does not match other parameters" do
      origin_of("def run(command, other)\n  sink(other)\nend", sources).should be_nil
    end

    it "does not match a local variable of the same name" do
      origin_of("def run\n  command = 1\n  sink(command)\nend", sources).should be_nil
    end

    it "does not match a block parameter of the same name" do
      origin_of("def run\n  [1].each { |command| sink(command) }\nend", sources).should be_nil
    end
  end
end
