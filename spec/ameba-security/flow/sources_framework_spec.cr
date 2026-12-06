require "../../spec_helper"

private def mapped(marker : String, type : String, body : String = "sink(dto)") : String
  "@[AC::Route::GET(\"/\")]\ndef show(#{marker} dto : #{type})\n  #{body}\nend"
end

private def with_body(name : String, parameters : String, body : String = "sink(user)") : String
  "@[AC::Route::POST(\"/\", body: #{name})]\ndef create(#{parameters})\n  #{body}\nend"
end

module Ameba::Security::Flow
  describe RequestSource do
    describe "mapped parameters" do
      %w[MapRequestBody MapQueryString].each do |name|
        it "matches a class-typed parameter marked with #{name}" do
          origin_of(mapped("@[ATHA::#{name}]", "Input")).should eq "dto"
        end
      end

      it "follows the members of the mapped parameter" do
        origin_of(mapped("@[ATHA::MapRequestBody]", "Input", "sink(dto.name.strip)")).should eq "dto"
      end

      it "does not match a mapped parameter of a scalar type" do
        %w[Int32 Int64? Bool UUID Time Float64].each do |type|
          origin_of(mapped("@[ATHA::MapRequestBody]", type)).should be_nil
        end
      end

      it "does not match a class-typed parameter without a mapping annotation" do
        origin_of(mapped("", "Input")).should be_nil
        origin_of(mapped("@[ATHA::MapTime]", "Input")).should be_nil
        origin_of(mapped("@[ATHA::MapUploadedFile]", "Input")).should be_nil
        origin_of(mapped("@[ATHA::Param::Info(description: \"x\")]", "Input")).should be_nil
      end

      it "does not match a mapped parameter of a def without a route annotation" do
        origin_of("def show(@[ATHA::MapRequestBody] dto : Input)\n  sink(dto)\nend").should be_nil
      end
    end

    describe "body parameters" do
      it "matches the parameter that the route names with a symbol" do
        origin_of(with_body(":user", "user : User")).should eq "user"
      end

      it "matches the parameter that the route names with a string or a bare name" do
        origin_of(with_body("\"user\"", "user : User")).should eq "user"
        origin_of(with_body("user", "user : User")).should eq "user"
      end

      it "follows the members of the body parameter" do
        origin_of(with_body(":user", "user : User", "sink(user.name.strip)")).should eq "user"
      end

      it "matches a body parameter typed as an array of a class" do
        origin_of(with_body(":users", "users : Array(User)", "sink(users)")).should eq "users"
      end

      it "does not match a body parameter of a scalar type" do
        %w[Int32 Int64? Bool UUID Time Float64 Array(Int32)].each do |type|
          origin_of(with_body(":count", "count : #{type}", "sink(count)")).should be_nil
        end
      end

      it "does not match another class-typed parameter of the same method" do
        origin_of(with_body(":user", "user : User, account : Account", "sink(account)")).should be_nil
      end

      it "does not match when the route names no parameter" do
        origin_of("@[AC::Route::POST(\"/\")]\ndef create(user : User)\n  sink(user)\nend").should be_nil
        origin_of(with_body("1", "user : User")).should be_nil
        origin_of(with_body("Api.user", "user : User")).should be_nil
        origin_of(with_body(":account", "user : User")).should be_nil
      end

      it "does not match a def without a route annotation" do
        origin_of("@[Documented(body: :user)]\ndef create(user : User)\n  sink(user)\nend").should be_nil
      end

      it "does not read a body name from a route annotation of a library that has no such argument" do
        origin_of("@[ARTA::Post(\"/\", body: :user)]\ndef create(user : User)\n  sink(user)\nend").should be_nil
      end
    end

    describe "host member" do
      it "matches the host of the request" do
        origin_of("sink(request.host)").should eq "request.host"
        origin_of("sink(env.request.host)").should eq "env.request.host"
      end
    end
  end
end
