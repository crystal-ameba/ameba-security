require "../../spec_helper"

private def sink_binding(code : String, name : String) : Flow::Binding?
  frame_at_sink(code).lookup(name)
end

private def annotation_names(code : String) : Array(String)
  frame_at_sink(code).root.annotations.map(&.path.to_s)
end

module Ameba::Security::Flow
  class CallNames
    include Listener

    getter names = Array(String).new

    def on_node(node : Crystal::Call, frame : Frame) : Nil
      names << node.name
    end
  end

  describe Frame do
    describe "assignments" do
      it "records plain assignments" do
        sink_values("x = 1\nx = 2\nsink", "x").should eq %w[1 2]
        sink_binding("x = 1\nsink", "x").should_not(be_nil).kind.local?.should be_true
      end

      it "records operator assignments" do
        sink_values("x = 1\nx += 2\nx ||= 3\nsink", "x").should eq %w[1 2 3]
      end

      it "records multiple assignment" do
        code = "a, b = 1, 2\nsink"
        sink_values(code, "a").should eq %w[1]
        sink_values(code, "b").should eq %w[2]
      end

      it "records one value for every target of a single value" do
        sink_values("a, b = foo\nsink", "b").should eq %w[foo]
      end

      it "records typed declarations with a value" do
        sink_values("x : Int32 = 5\nsink", "x").should eq %w[5]
      end

      it "declares typed declarations without a value" do
        sink_values("x : Int32\nsink", "x").should eq Array(String).new
      end

      it "knows only assignments seen so far" do
        code = "x = 1\nsink\nx = 2"
        sink_values(code, "x").should eq %w[1]
      end

      it "does not know names assigned later" do
        sink_values("sink\nx = 1", "x").should be_nil
      end

      it "declares rescue variables" do
        sink_binding("begin\nrescue ex\n  sink\nend", "ex").should_not be_nil
      end
    end

    describe "unit" do
      it "is the method for code inside a method" do
        frame = frame_at_sink("def run(items)\n  items.each { |item| sink }\nend")
        frame.unit.node.should be_a(Crystal::Def)
      end

      it "is the outermost block for code outside a method" do
        frame = frame_at_sink("get \"/a\" do |env|\n  items.each { |item| sink }\nend")
        frame.unit.node.to_s.should start_with("do |env|")
      end

      it "is the file for a statement outside any block" do
        frame = frame_at_sink("x = 1\nsink")
        frame.unit.root?.should be_true
      end
    end

    describe "def frames" do
      it "declares parameters" do
        frame = frame_at_sink("def run(a, *rest, b = 1, &block)\n  sink\nend")
        %w[a rest b block].each do |name|
          frame.lookup(name).should_not(be_nil).kind.parameter?.should be_true
        end
      end

      {
        "a plain argument"               => "def run(a)\n  sink\nend",
        "an argument with a default"     => "def run(a = 1)\n  sink\nend",
        "a splat argument"               => "def run(*a)\n  sink\nend",
        "a double splat argument"        => "def run(**a)\n  sink\nend",
        "a block argument"               => "def run(&a)\n  sink\nend",
        "a keyword argument"             => "def run(*, a)\n  sink\nend",
        "an argument with an outer name" => "def run(with a)\n  sink\nend",
      }.each do |slot, code|
        it "declares #{slot} as a parameter" do
          frame_at_sink(code).lookup("a").should_not(be_nil).kind.parameter?.should be_true
        end
      end

      it "is a root frame" do
        frame_at_sink("def run(a)\n  sink\nend").root?.should be_true
      end

      it "does not see the outer scope" do
        frame_at_sink("x = 1\ndef run\n  sink\nend").lookup("x").should be_nil
      end

      it "does not share names between defs" do
        code = "def one\n  x = 1\nend\ndef two\n  sink\nend"
        sink_values(code, "x").should be_nil
      end

      it "returns the def as root node" do
        frame_at_sink("def run\n  [1].each { sink }\nend").root.node.should be_a(Crystal::Def)
      end
    end

    describe "top level" do
      it "is a root frame" do
        frame = frame_at_sink("x = 1\nsink")
        frame.root?.should be_true
        frame.root.should eq frame
      end

      it "shares names with class bodies" do
        sink_binding("class A\n  x = 1\n  sink\nend", "x").should_not be_nil
      end
    end

    describe "blocks" do
      it "creates a child frame" do
        frame = frame_at_sink("[1].each { sink }")
        frame.root?.should be_false
        frame.parent.should_not(be_nil).root?.should be_true
      end

      it "declares block parameters with their owner call" do
        binding = sink_binding("items.each do |item|\n  sink\nend", "item").should_not(be_nil)
        binding.kind.block_parameter?.should be_true
        binding.owner.should_not(be_nil).name.should eq "each"
      end

      it "declares unpacked block parameters" do
        code = "pairs.each do |(key, value), index|\n  sink\nend"
        %w[key value index].each do |name|
          sink_binding(code, name).should_not(be_nil).kind.block_parameter?.should be_true
        end
      end

      it "declares proc literal parameters" do
        binding = sink_binding("->(x : String) { sink }", "x").should_not(be_nil)
        binding.kind.block_parameter?.should be_true
        binding.owner.should be_nil
      end

      it "makes a block local name invisible outside" do
        sink_values("[1].each { y = 1 }\nsink", "y").should be_nil
      end

      it "sees names of enclosing frames" do
        sink_values("x = 1\n[1].each { sink }", "x").should eq %w[1]
      end

      it "assigns to the nearest enclosing frame that has the name" do
        code = "x = 1\n[1].each { x = 2 }\nsink"
        sink_values(code, "x").should eq %w[1 2]
      end

      it "assigns to a binding of an intermediate frame" do
        code = "[1].each do\n  y = 1\n  [2].each { y = 2 }\n  sink\nend"
        sink_values(code, "y").should eq %w[1 2]
      end

      it "keeps names local to blocks when no frame has them yet" do
        code = "get(\"/a\") { id = 1 }\nget(\"/b\") { id = 2\n  sink }"
        sink_values(code, "id").should eq %w[2]
      end

      it "does not assign to an outer name defined later" do
        code = "[1].each { x = 1 }\nx = 2\nsink"
        sink_values(code, "x").should eq %w[2]
      end

      it "lets block parameters shadow outer names" do
        code = "x = 1\n[1].each do |x|\n  sink\nend"
        sink_binding(code, "x").should_not(be_nil).kind.block_parameter?.should be_true
      end

      it "remembers the frame of an assignment made in a block" do
        code = "x = 1\n[1].each { |i| x = i }\nsink"
        assignment = sink_binding(code, "x").should_not(be_nil).assignments.last
        assignment.frame.lookup("i").should_not be_nil
      end
    end

    describe "macro code" do
      it "does not visit macro expressions" do
        calls = Array(String).new
        visit_flow("a = {{ foo(1) }}") { |node, _| calls << node.name if node.is_a?(Crystal::Call) }
        calls.should be_empty
      end

      it "does not visit macro definitions" do
        calls = Array(String).new
        visit_flow("macro m\n  {% foo(1) %}\n  bar\nend") { |node, _| calls << node.name if node.is_a?(Crystal::Call) }
        calls.should be_empty
      end

      it "does not visit macro conditionals and loops" do
        calls = Array(String).new
        code = "{% if flag? %}\n  foo\n{% end %}\n{% for x in y %}\n  bar\n{% end %}"
        visit_flow(code) { |node, _| calls << node.name if node.is_a?(Crystal::Call) }
        calls.should be_empty
      end
    end
  end

  describe "enclosing nodes" do
    it "lists enclosing nodes innermost last" do
      chain = at_sink("if a\n  begin\n    sink\n  rescue\n  end\nend") do |frame|
        frame.enclosing.map(&.class.name.split("::").last)
      end
      chain.should_not(be_nil).should eq %w[If ExceptionHandler]
    end

    it "does not include the node itself" do
      at_sink("sink", &.enclosing.any?(Crystal::Call)).should be_false
    end

    it "starts empty in a block frame" do
      at_sink("if a\n  [1].each { sink }\nend") { |frame| frame.enclosing.map(&.class.name.split("::").last) }
        .should eq Array(String).new
    end

    it "is balanced after the walk" do
      frame = nil
      visit_flow("if a\n  b\nend\nsink") { |node, current| frame = current if node.is_a?(Crystal::Call) && node.name == "sink" }
      frame.should_not(be_nil).enclosing.should be_empty
    end

    it "includes enclosing unless and case nodes" do
      at_sink("case a\nwhen 1\n  unless b\n    sink\n  end\nend") do |frame|
        frame.enclosing.map(&.class.name.split("::").last)
      end.should eq %w[Case When Unless]
    end
  end

  describe "ancestors" do
    it "lists enclosing nodes of every frame, outermost first" do
      code = "def run\n  if a\n    [1].each { sink }\n  end\nend"
      at_sink(code) { |frame| frame.ancestors.map(&.class.name.split("::").last) }
        .should eq %w[If Call]
      at_sink(code, &.enclosing.any?(Crystal::If)).should be_false
      at_sink(code, &.ancestors.any?(Crystal::If)).should be_true
    end

    it "returns a new array on each call" do
      at_sink("if a\n  sink\nend") { |frame| frame.ancestors.same?(frame.ancestors) }.should be_false
    end

    it "equals enclosing in a root frame" do
      at_sink("if a\n  sink\nend") { |frame| frame.ancestors == frame.enclosing }.should be_true
    end
  end

  describe "whole frame calls" do
    it "finds calls independent of order" do
      code = "def run\n  sink\n  later_call\nend"
      at_sink(code, &.calls?("later_call")).should be_true
    end

    it "finds calls in nested blocks of the root frame" do
      code = "def run\n  [1].each { inner }\n  [2].each { sink }\nend"
      at_sink(code, &.root.calls?("inner")).should be_true
      at_sink(code, &.calls?("inner")).should be_false
    end

    it "does not find missing calls" do
      at_sink("def run\n  sink\nend", &.calls?("other")).should be_false
    end

    it "is limited to the def" do
      code = "def one\n  hidden\nend\ndef two\n  sink\nend"
      at_sink(code, &.root.calls?("hidden")).should be_false
    end

    it "memoises the call names" do
      at_sink("sink") { |frame| frame.call_names.same?(frame.call_names) }.should be_true
    end
  end

  describe Listener do
    it "receives nodes from the walk" do
      listener = CallNames.new
      Visitor.walk(Crystal::Parser.parse("foo\nbar(baz)"), listener)
      listener.names.should eq %w[foo bar baz]
    end
  end

  describe Visitor do
    it "notifies about the documented node types" do
      code = <<-'CRYSTAL'
        def run(a)
          x = "#{a}"
          x += "b" if a || a && a
          unless a
          end
          case a
          when 1
          end
          foo
        end
        CRYSTAL
      types = Set(String).new
      visit_flow(code) { |node, _| types << node.class.name.split("::").last }
      %w[Def Assign OpAssign StringInterpolation If Or And Unless Case Call].each do |type|
        types.should contain(type)
      end
    end

    describe "annotations" do
      it "exposes the annotations right above a def" do
        code = <<-CRYSTAL
          class Web
            @[Route::GET("/")]
            @[Cached]
            def show
              sink
            end
          end
          CRYSTAL
        annotation_names(code).should eq ["Route::GET", "Cached"]
      end

      it "exposes the annotations above a def with a visibility modifier" do
        code = <<-CRYSTAL
          @[Route::GET("/")]
          private def show
            sink
          end
          CRYSTAL
        annotation_names(code).should eq ["Route::GET"]
      end

      it "is empty for a def without annotations" do
        annotation_names("def show\n  sink\nend").should be_empty
      end

      it "is empty for the file frame, blocks and procs" do
        frame_at_sink("@[Route::GET(\"/\")]\nclass Web\n  sink\nend").annotations.should be_empty
        frame_at_sink("[1].each { sink }").annotations.should be_empty
        frame_at_sink("-> { sink }").annotations.should be_empty
      end

      it "does not leak to the next def" do
        code = <<-CRYSTAL
          class Web
            @[Route::GET("/")]
            def show
              1
            end

            def other
              sink
            end
          end
          CRYSTAL
        annotation_names(code).should be_empty
      end

      it "does not pass an annotation of a class to its first def" do
        code = <<-CRYSTAL
          @[Route::GET("/")]
          class Web
            def show
              sink
            end
          end
          CRYSTAL
        annotation_names(code).should be_empty
      end

      it "does not pass an annotation of another statement to the next def" do
        code = <<-CRYSTAL
          class Web
            @[Route::GET("/")]
            property name : String

            def show
              sink
            end
          end
          CRYSTAL
        annotation_names(code).should be_empty
      end
    end

    it "passes the enclosing frame to calls" do
      frames = Array(Frame).new
      visit_flow("foo\n[1].each { bar }") do |node, frame|
        frames << frame if node.is_a?(Crystal::Call) && node.name.in?("foo", "bar")
      end
      frames.map(&.root?).should eq [true, false]
    end
  end
end
