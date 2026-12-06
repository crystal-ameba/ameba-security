require "../../spec_helper"

module Ameba::Security::Support
  private def self.written(code : String) : Array(String)
    found = Array(String).new
    visit_flow(code) do |node, frame|
      next unless node.is_a?(Crystal::Call)

      HeaderWrites.of(node, frame).each { |write| found << "#{write.text(frame)}=#{write.value}" }
    end
    found
  end

  describe HeaderWrites do
    it "finds the documented single writes" do
      written(%(response.headers["A"] = x)).should eq ["A=x"]
      written(%(response.headers.add("A", x))).should eq ["A=x"]
      written(%(response.headers.add?("A", x))).should eq ["A=x"]
    end

    it "finds the pairs of merge! with a hash or named tuple literal" do
      written(%(response.headers.merge!({"A" => x, "B" => y}))).should eq ["A=x", "B=y"]
      written(%(response.headers.merge!({"A": x}))).should eq ["A=x"]
    end

    it "ignores merge! with a value that is not a literal" do
      written("response.headers.merge!(extra)").should be_empty
    end

    it "does not know set" do
      written(%(response.headers.set("A", x))).should be_empty
    end

    it "finds a response by type, position, derivation and local" do
      written(%(def run(res : HTTP::Server::Response)\n  res.headers["A"] = x\nend)).should eq ["A=x"]
      written(%(get "/" do |ctx|\n  ctx.response.headers["A"] = x\nend)).should eq ["A=x"]
      written(%(h = env.response.headers\nh["A"] = x)).should eq ["A=x"]
    end

    it "resolves a name held in a constant" do
      written(%(NAME = "A"\nresponse.headers[NAME] = x)).should eq ["A=x"]
    end

    it "ignores the headers of other objects" do
      written(%(client.headers["A"] = x)).should be_empty
      written(%(h = client.headers\nh["A"] = x)).should be_empty
      written(%(headers["A"] = x)).should be_empty
    end
  end
end
