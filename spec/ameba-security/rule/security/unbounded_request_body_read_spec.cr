require "../../../spec_helper"

module Ameba::Rule::Security
  describe UnboundedRequestBodyRead do
    msg = UnboundedRequestBodyRead::MSG
    checked_msg = UnboundedRequestBodyRead::MSG_CHECKED
    high = UnboundedRequestBodyRead.from_yaml("MinConfidence: High")
    medium = UnboundedRequestBodyRead.from_yaml("MinConfidence: Medium")
    low = UnboundedRequestBodyRead.from_yaml("MinConfidence: Low")
    custom = UnboundedRequestBodyRead.from_yaml("MinConfidence: Medium\nSanitizers: [LimitedIO.new]")

    describe "flagged reads" do
      it "flags a read through not_nil!" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          payload = env.request.body.not_nil!.gets_to_end
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a read without a receiver before request" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          payload = request.body.not_nil!.gets_to_end
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags getb_to_end" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          payload = context.request.body.not_nil!.getb_to_end
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a read through try with a block" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          payload = env.request.body.try &.gets_to_end
                                         # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a read through a local variable" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          body = env.request.body.not_nil!
          payload = body.gets_to_end
                  # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a read through a guarded local variable" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          if body = env.request.body
            payload = body.gets_to_end
                    # ^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "is hidden at high confidence" do
        expect_no_issues high, <<-CRYSTAL
          payload = env.request.body.not_nil!.gets_to_end
          CRYSTAL
      end
    end

    describe "size limits" do
      it "allows a body wrapped in IO::Sized" do
        expect_no_issues medium, <<-CRYSTAL
          payload = IO::Sized.new(env.request.body.not_nil!, 1_000_000).gets_to_end
          CRYSTAL
      end

      it "allows a local wrapped in IO::Sized" do
        expect_no_issues medium, <<-CRYSTAL
          body = env.request.body.not_nil!
          body = IO::Sized.new(body, 1_000_000)
          payload = body.gets_to_end
          CRYSTAL
      end

      it "allows a configured limiter" do
        expect_no_issues custom, <<-CRYSTAL
          body = LimitedIO.new(env.request.body.not_nil!, 1_000_000)
          payload = body.gets_to_end
          CRYSTAL
      end

      it "flags a limiter that is not configured" do
        expect_issue custom, <<-CRYSTAL, msg: msg
          body = env.request.body.not_nil!
          body = IO::Sized.new(body, 1_000_000)
          payload = body.gets_to_end
                  # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "lowers a read after a comparison of content_length to low" do
        expect_no_issues medium, <<-CRYSTAL
          def read(env)
            return if env.request.content_length.to_i > 1_000
            env.request.body.not_nil!.gets_to_end
          end
          CRYSTAL
        expect_issue low, <<-CRYSTAL, msg: checked_msg
          def read(env)
            return if env.request.content_length.to_i > 1_000
            env.request.body.not_nil!.gets_to_end
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers a read after a comparison of the Content-Length header to low" do
        expect_issue low, <<-CRYSTAL, msg: checked_msg
          def read(env)
            return if env.request.headers["Content-Length"].to_i > 1_000
            env.request.body.not_nil!.gets_to_end
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers a read that is the branch of a length condition" do
        expect_issue low, <<-CRYSTAL, msg: checked_msg
          def read(env)
            env.request.body.not_nil!.gets_to_end if env.request.content_length.to_i < 1_000
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not count a test that sets no upper bound" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          def read(env)
            return if env.request.content_length == 0
            env.request.body.not_nil!.gets_to_end
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not count a mention of the length" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          def read(env)
            logger.info env.request.content_length
            env.request.body.not_nil!.gets_to_end
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not count a comparison that comes after the read" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          def read(env)
            payload = env.request.body.not_nil!.gets_to_end
                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            raise "big" if env.request.content_length.to_i > 1_000
          end
          CRYSTAL
      end

      it "flags a method that checks the length in another method" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          def check(env)
            env.request.content_length
          end

          def read(env)
            env.request.body.not_nil!.gets_to_end
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "other reads" do
      it "flags IO.copy of the body without a limit" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          IO.copy(env.request.body.not_nil!, target)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows IO.copy of the body with a limit" do
        expect_no_issues medium, <<-CRYSTAL
          IO.copy(env.request.body.not_nil!, target, 1_000_000)
          CRYSTAL
      end

      it "allows IO.copy of a body wrapped in IO::Sized" do
        expect_no_issues medium, <<-CRYSTAL
          IO.copy(IO::Sized.new(env.request.body.not_nil!, 1_000_000), target)
          CRYSTAL
      end

      it "flags a read through a cast" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          payload = env.request.body.as(IO).gets_to_end
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a read in a class-level route block" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          class Imports::Create < BrowserAction
            post "/imports" do
              payload = request.body.not_nil!.gets_to_end
                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "does not report parsers that read the body themselves" do
        expect_no_issues medium, <<-CRYSTAL
          data = JSON.parse(env.request.body.not_nil!)
          CRYSTAL
      end

      it "does not match a receiver that only ends in IO" do
        expect_no_issues medium, <<-CRYSTAL
          Other::IO.copy(env.request.body.not_nil!, target)
          CRYSTAL
      end

      it "allows reading a response body" do
        expect_no_issues medium, <<-CRYSTAL
          payload = response.body_io.gets_to_end
          payload = client.get(url).body.gets_to_end
          CRYSTAL
      end

      it "allows reading a file" do
        expect_no_issues medium, <<-CRYSTAL
          payload = File.open(path, &.gets_to_end)
          CRYSTAL
      end

      it "allows a bounded read of the request body" do
        expect_no_issues medium, <<-CRYSTAL
          payload = env.request.body.not_nil!.gets(1024)
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues medium, <<-CRYSTAL, path: "src/route_spec.cr"
          payload = env.request.body.not_nil!.gets_to_end
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues medium, <<-CRYSTAL
          macro read
            env.request.body.not_nil!.gets_to_end
          end
          CRYSTAL
      end
    end
  end
end
