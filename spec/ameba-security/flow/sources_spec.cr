require "../../spec_helper"

private def request_source?(expression : String) : Bool
  origin_of("sink(#{expression})").nil? ? false : true
end

private def answers_at_sink(code : String) : {Bool?, Bool?}
  source = Flow::RequestSource.new
  answers = {nil, nil}
  visit_flow(code) do |node, frame|
    next unless node.is_a?(Crystal::Call) && node.name == "sink"

    answers = {source.matches?(node.args.first, frame), source.handed_in?(node.args.first, frame)}
  end
  answers
end

private def routed(route : String, parameter : String = "name : String", body : String = "sink(name)") : String
  "@[#{route}]\ndef show(#{parameter})\n  #{body}\nend"
end

private def extra_origin(code : String, *patterns : String) : String?
  sources = [Flow::RequestSource.new(Flow::CallPatternSet.from_config(patterns.to_a))] of Flow::TaintSource
  origin_of(code, sources)
end

module Ameba::Security::Flow
  describe RequestSource do
    describe "parameter roots" do
      %w[params query_params route_params form_params cookies].each do |root|
        it "matches #{root} as a call without receiver" do
          request_source?(root).should be_true
          request_source?("#{root}[\"id\"]").should be_true
        end

        it "does not match #{root} as an argument or an instance variable that is request data only by its name" do
          request_source?("@#{root}").should be_false
          origin_of("def run(#{root})\n  sink(#{root})\nend").should be_nil
          origin_of("[1].each { |#{root}| sink(#{root}) }").should be_nil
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

      it "keeps unbound names and receiverless calls" do
        origin_of("sink(params[\"a\"])").should eq "params[\"a\"]"
        origin_of("sink(@params[\"a\"])").should be_nil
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
          request_source?("#{root}.keep_alive?").should be_false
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
          request_source?("#{root}.request.keep_alive?").should be_false
          request_source?("#{root}.request").should be_false
          request_source?(root).should be_false
        end
      end
    end

    describe "routed parameters" do
      ["AC::Route::GET(\"/files/:name\")", "ARTA::Get(\"/\")", "ARTA::Route(\"/\", methods: \"POST\")", "ActionController::Route::WebSocket(\"/\")", "Athena::Routing::Annotations::Get(\"/\")", "AC::Route::Filter(:before_action)", "::ARTA::Link(\"/\")"].each do |route|
        it "matches a parameter under @[#{route}]" do
          origin_of(routed(route)).should eq "name"
        end
      end

      %w[Get Post Put Patch Delete Head Link Unlink Route].each do |verb|
        it "matches the Athena annotation #{verb}" do
          origin_of(routed("ARTA::#{verb}(\"/\")")).should eq "name"
        end
      end

      %w[GET POST PUT PATCH DELETE OPTIONS WebSocket Filter].each do |verb|
        it "matches the action-controller annotation #{verb}" do
          origin_of(routed("AC::Route::#{verb}(\"/\")")).should eq "name"
        end
      end

      it "does not match a name that the library of the prefix does not have" do
        ["ARTA::GET(\"/\")", "ARTA::Options(\"/\")", "ARTA::Filter(\"/\")", "AC::Route::Get(\"/\")", "AC::Route::HEAD(\"/\")"].each do |route|
          origin_of(routed(route)).should be_nil
        end
      end

      it "does not match a route annotation by its last name only" do
        ["Other::Get(\"/\")", "Route::GET(\"/\")", "Web::Post(\"/\")", "Route", "Get"].each do |route|
          origin_of(routed(route)).should be_nil
        end
      end

      it "matches an annotation written through an alias of the file" do
        origin_of("alias Verbs = Athena::Routing::Annotations\n#{routed("Verbs::Get(\"/\")")}").should eq "name"
      end

      it "matches when one of several annotations is a route" do
        origin_of("@[Cached]\n@[AC::Route::POST(\"/\")]\n@[Audited]\ndef show(name : String)\n  sink(name)\nend").should eq "name"
      end

      it "matches a routed def with a visibility modifier" do
        origin_of("@[AC::Route::GET(\"/\")]\nprivate def show(name : String)\n  sink(name)\nend").should eq "name"
      end

      it "matches an unrestricted parameter" do
        origin_of(routed("AC::Route::GET(\"/\")", "name")).should eq "name"
      end

      it "matches a parameter with a default value and a method of it" do
        origin_of(routed("AC::Route::GET(\"/\")", "name : String = \"x\"", "sink(name.strip)")).should eq "name"
      end

      [
        "String", "::String", "String?", "String | Int64", "Array(String)", "Set(String)",
        "Hash(String, String)", "Hash(String, Array(String))", "Tuple(String, Int32)",
        "NamedTuple(url: String, verb: String)", "Array(String)?", "Int32 | String",
      ].each do |restriction|
        it "matches a parameter of type #{restriction}" do
          origin_of(routed("AC::Route::GET(\"/\")", "name : #{restriction}")).should eq "name"
        end
      end

      [
        "Int32", "Int32?", "Int32 | Nil", "Bool", "UUID", "Time", "Float64", "UploadedFile", "Models::User",
        "JSON::Any", "IO", "Bytes", "Array(Int32)", "Hash(Symbol, Int32)", "NamedTuple(id: Int32)", "Array(Models::User)",
      ].each do |restriction|
        it "does not match a parameter of type #{restriction}" do
          origin_of(routed("AC::Route::GET(\"/\")", "name : #{restriction}")).should be_nil
        end
      end

      it "matches a splat parameter of type String" do
        origin_of(routed("AC::Route::GET(\"/\")", "*name : String")).should eq "name"
      end

      it "does not match a splat parameter of another type" do
        origin_of(routed("AC::Route::GET(\"/\")", "*name : Int32")).should be_nil
      end

      it "does not match a parameter of a def without a route annotation" do
        origin_of(routed("Cached")).should be_nil
        origin_of("def show(name : String)\n  sink(name)\nend").should be_nil
      end

      it "does not match a name that merely contains a verb" do
        origin_of(routed("Web::Getter(\"/\")")).should be_nil
        origin_of(routed("Web::Outer::Cached")).should be_nil
      end

      it "does not match a local variable that is not a parameter" do
        origin_of(routed("AC::Route::GET(\"/\")", "id : Int32", "other = 1\n  sink(other)")).should be_nil
      end

      it "does not leak to the next def" do
        code = "@[AC::Route::GET(\"/\")]\ndef show(name : String)\n  name\nend\n\ndef other(name : String)\n  sink(name)\nend"
        origin_of(code).should be_nil
      end

      it "matches inside a block and a proc of the routed def" do
        origin_of(routed("AC::Route::GET(\"/\")", body: "[1].each { sink(name) }")).should eq "name"
        origin_of(routed("AC::Route::GET(\"/\")", body: "-> { sink(name) }.call")).should eq "name"
      end

      it "does not match a block parameter that shadows the parameter" do
        origin_of(routed("AC::Route::GET(\"/\")", body: "[1].each { |name| sink(name) }")).should be_nil
      end

      it "follows a local derived from the parameter" do
        origin_of(routed("AC::Route::GET(\"/\")", body: "path = File.join(\"a\", name)\n  sink(path)")).should eq "name"
      end
    end

    describe "a routed parameter with a new value" do
      body_with = ->(statements : String) { routed("AC::Route::GET(\"/\")", body: statements) }

      it "is no request data after the assignment" do
        origin_of(body_with.call("name = \"x\"; sink(name)")).should be_nil
        origin_of(body_with.call("name = row.name; sink(name)")).should be_nil
        origin_of(body_with.call("if a; name = \"x\"; sink(name); end")).should be_nil
        origin_of(body_with.call("name = \"x\"; items.each { sink(name) }")).should be_nil
      end

      {
        "built from the old one"         => %q(name = name.strip; sink(name)),
        "built from the old one twice"   => %q(name = name.strip; name = "#{name}.txt"; sink(name)),
        "built from another name for it" => %q(a = name; name = a.strip; sink(name)),
        "that is the old one"            => %q(name = name; sink(name)),
        "in one branch"                  => %q(if a; b; name = "x"; end; sink(name)),
        "with a trailing if"             => %q(name = "x" if name.empty?; sink(name)),
        "with ||="                       => %q(name ||= "x"; sink(name)),
        "with +="                        => %q(name += "x"; sink(name)),
        "in a block"                     => %q(items.each { a; name = "x" }; sink(name)),
        "shared by several names"        => %q(name, a = b; sink(name)),
        "after the use"                  => %q(sink(name); name = "x"),
      }.each do |action, statements|
        it "stays request data with a value #{action}" do
          origin_of(body_with.call(statements)).should eq "name"
        end
      end

      it "is request data for another name that got it before" do
        origin_of(body_with.call("a = name; name = \"x\"; sink(a)")).should eq "name"
        origin_of(body_with.call("name, a = \"x\", name; sink(a)")).should eq "name"
      end
    end

    describe "extra sources" do
      it "matches a bare name with and without a receiver" do
        extra_origin("sink(current_params)", "current_params").should eq "current_params"
        extra_origin("sink(ctx.current_params)", "current_params").should eq "ctx.current_params"
        extra_origin("sink(current_params[\"a\"])", "current_params").should eq "current_params"
      end

      it "matches a call with arguments" do
        extra_origin("sink(fetch_input(\"a\"))", "fetch_input").should eq "fetch_input(\"a\")"
      end

      it "matches a type and name" do
        extra_origin("sink(Session.input)", "Session.input").should eq "Session.input"
        extra_origin("sink(::Session.input)", "Session.input").should eq "::Session.input"
        extra_origin("sink(other.input)", "Session.input").should be_nil
      end

      it "matches a name on any receiver with the hash form" do
        extra_origin("sink(a.b.input)", "#input").should eq "a.b.input"
      end

      it "does not match other names" do
        extra_origin("sink(other_params)", "current_params").should be_nil
      end

      it "keeps the built-in sources" do
        extra_origin("sink(params[\"a\"])", "current_params").should eq "params[\"a\"]"
      end

      it "has no extra sources by default" do
        origin_of("sink(current_params)").should be_nil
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

    it "follows the parameter through its new values" do
      origin_of("def run(command)\n  command = command.strip\n  command = command.downcase\n  sink(command)\nend", sources).should eq "command"
      origin_of("def run(command)\n  command = command.strip\n  command = \"x\"\n  sink(command)\nend", sources).should be_nil
    end

    it "does not match a local variable of the same name" do
      origin_of("def run\n  command = 1\n  sink(command)\nend", sources).should be_nil
    end

    it "does not match a block parameter of the same name" do
      origin_of("def run\n  [1].each { |command| sink(command) }\nend", sources).should be_nil
    end
  end

  describe RequestSource, "handed in values" do
    it "answers true for a value that is request data only by its name" do
      matches, handed_in = answers_at_sink("def run(params)\n  sink(params[\"file\"])\nend")
      matches.should be_false
      handed_in.should be_true
    end

    it "answers false for the accessor of the framework" do
      matches, handed_in = answers_at_sink("def run\n  sink(params[\"file\"])\nend")
      matches.should be_true
      handed_in.should be_false
    end
  end
end
