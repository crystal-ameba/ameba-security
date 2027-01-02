require "../../spec_helper"

private def entry_of(code : String) : Ameba::Security::Support::FileCalls::Entry?
  found = nil.as(Ameba::Security::Support::FileCalls::Entry?)
  visit_flow(code) do |node, frame|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    call = node.args.first.as(Crystal::Call)
    found = Ameba::Security::Support::FileCalls.find_variable(call, frame)
  end
  found
end

private def paths_of(code : String) : Array(String)
  call = Crystal::Parser.parse(code).as(Crystal::Call)
  entry = Ameba::Security::Support::FileCalls::INDEX[call.name].first
  entry.paths(call).map(&.to_s)
end

module Ameba::Security::Support
  describe FileCalls do
    describe ".lookup" do
      it "finds a read" do
        entry = entry_of("sink(File.read(path))").should_not(be_nil)
        entry.kind.should eq FileCalls::Kind::Read
        entry.name.should eq "File.read"
      end

      it "finds a write" do
        entry_of("sink(File.write(path, data))").should_not(be_nil).kind.should eq FileCalls::Kind::Write
      end

      it "finds a delete" do
        entry_of("sink(File.delete(path))").should_not(be_nil).kind.should eq FileCalls::Kind::Delete
      end

      it "finds a move" do
        entry_of("sink(File.rename(from, to))").should_not(be_nil).kind.should eq FileCalls::Kind::Move
      end

      it "finds a listing" do
        entry_of("sink(Dir.children(path))").should_not(be_nil).kind.should eq FileCalls::Kind::List
      end

      it "finds a test" do
        entry_of("sink(File.exists?(path))").should_not(be_nil).kind.should eq FileCalls::Kind::Test
      end

      it "finds a call of FileUtils" do
        entry = entry_of("sink(FileUtils.rm_rf(path))").should_not(be_nil)
        entry.kind.should eq FileCalls::Kind::Delete
        entry.on_directory?.should be_true
      end

      it "marks a call on one file" do
        entry_of("sink(File.delete(path))").should_not(be_nil).on_directory?.should be_false
      end

      it "accepts a leading double colon" do
        entry_of("sink(::File.read(path))").should_not(be_nil)
      end

      it "accepts an alias of the file" do
        entry_of("alias Disk = File\nsink(Disk.read(path))").should_not(be_nil)
      end

      it "does not match a look-alike receiver" do
        entry_of("sink(Other::File.read(path))").should be_nil
      end

      it "does not match a call on a value" do
        entry_of("sink(store.read(path))").should be_nil
      end

      it "does not match a call without a path" do
        entry_of("sink(File.join(a, b))").should be_nil
      end
    end

    describe "modes" do
      it "reads when no mode is given" do
        entry_of("sink(File.open(path))").should_not(be_nil).kind.should eq FileCalls::Kind::Read
      end

      it "reads with a read mode" do
        entry_of(%q(sink(File.new(path, "r")))).should_not(be_nil).kind.should eq FileCalls::Kind::Read
      end

      it "writes with a write mode" do
        entry_of(%q(sink(File.open(path, "w")))).should_not(be_nil).kind.should eq FileCalls::Kind::Write
      end

      it "writes with an append mode given by name" do
        entry_of(%q(sink(File.open(path, mode: "a")))).should_not(be_nil).kind.should eq FileCalls::Kind::Write
      end

      it "writes with a read and write mode" do
        entry_of(%q(sink(File.new(path, "r+")))).should_not(be_nil).kind.should eq FileCalls::Kind::Write
      end
    end

    describe "#paths" do
      it "gives the first argument" do
        paths_of(%q(File.read("a", "b"))).should eq [%q("a")]
      end

      it "gives both paths of a move" do
        paths_of("File.rename(from, to)").should eq ["from", "to"]
      end

      it "gives the file of a time change" do
        paths_of("File.utime(a, b, path)").should eq ["path"]
      end

      it "gives every pattern of a glob" do
        paths_of("Dir.glob(a, b)").should eq ["a", "b"]
      end

      it "gives a path argument given by name" do
        paths_of("File.tempfile(dir: folder)").should eq ["folder"]
      end

      it "gives nothing for a call without the path" do
        paths_of("File.tempfile").should be_empty
      end
    end

    describe "#destinations" do
      it "gives the created path of a copy" do
        call = Crystal::Parser.parse("File.copy(from, to)").as(Crystal::Call)
        FileCalls::INDEX["copy"].first.destinations(call).map(&.to_s).should eq ["to"]
      end
    end
  end
end
