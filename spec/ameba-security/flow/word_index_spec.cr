require "../../spec_helper"

private def index_of(files : Hash(String, String)) : Flow::WordIndex
  index = Flow::WordIndex.new
  files.each { |path, text| index.add(path, text) }
  index
end

module Ameba::Security::Flow
  describe WordIndex do
    it "gives the files that hold a word" do
      index = index_of({"a.cr" => "def known_name?(x)\nend", "b.cr" => "x = 1", "c.cr" => "known_name"})
      index.paths("known_name").should eq %w[a.cr c.cr]
      index.paths("x").should eq %w[a.cr b.cr]
      index.paths("missing").should be_empty
    end

    it "gives a file once" do
      index_of({"a.cr" => "x x\nx"}).paths("x").should eq %w[a.cr]
    end

    it "takes only whole words" do
      index = index_of({"a.cr" => "known_name2 :name @page"})
      index.paths("known_name").should be_empty
      index.paths("known").should be_empty
      index.paths("name").should eq %w[a.cr]
      index.paths("page").should eq %w[a.cr]
    end

    it "reads text that is not valid UTF-8" do
      index_of({"a.cr" => "name\xFFpage\u{e9}x"}).paths("page").should eq %w[a.cr]
    end
  end
end
