require "../../../spec_helper"

module Ameba::Rule::Security
  describe ExceptionDetailsInResponse do
    high = ExceptionDetailsInResponse::MSG_BACKTRACE
    serialised = ExceptionDetailsInResponse::MSG_SERIALISED
    soft = ExceptionDetailsInResponse::MSG_MESSAGE
    subject = ExceptionDetailsInResponse.new
    medium = ExceptionDetailsInResponse.from_yaml("MinConfidence: Medium")
    low = ExceptionDetailsInResponse.from_yaml("MinConfidence: Low")

    describe "backtrace shapes" do
      it "flags a backtrace printed to the response" do
        expect_issue subject, <<-'CRYSTAL', msg: high
          def handle(env)
            work
          rescue ex
            env.response.print(ex.backtrace.join("\n"))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags inspect_with_backtrace appended to the response" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(response)
            work
          rescue error : IO::Error
            response << error.inspect_with_backtrace
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a backtrace that goes through a local variable" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(context)
            work
          rescue ex
            trace = ex.backtrace?
            context.response.write(trace.to_s)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a backtrace passed to a render call" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle
            work
          rescue ex
            error_report(500, "failed", backtrace: ex.backtrace)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a backtrace passed to halt" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(env)
            work
          rescue ex
            halt env, 500, ex.inspect_with_backtrace
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a named backtrace argument of any call" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle
            work
          rescue ex
            respond(500, backtrace: ex.backtrace)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not flag a backtrace in a literal that is only serialised by default" do
        expect_no_issues subject, <<-CRYSTAL
          def handle
            work
          rescue ex
            {error: "failed", trace: ex.backtrace}.to_json
          end
          CRYSTAL
      end

      it "flags a backtrace in a literal that is only serialised at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: serialised
          def handle
            work
          rescue ex
            {error: "failed", trace: ex.backtrace}.to_json
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a literal held in a variable that is only serialised at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: serialised
          def handle
            work
          rescue ex
            body = {"trace" => ex.backtrace}
            body.to_json
          # ^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports one issue for nested sinks" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(env)
            work
          rescue ex
            halt env, 500, {trace: ex.backtrace}.to_json
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a backtrace inside a block in the rescue clause" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(env)
            work
          rescue ex
            [1].each do
              env.response.print(ex.backtrace?)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end
    end

    describe "not flagged" do
      it "ignores a backtrace outside a rescue clause" do
        expect_no_issues subject, <<-CRYSTAL
          def handle(env, error)
            env.response.print(error.inspect_with_backtrace)
          end
          CRYSTAL
      end

      it "ignores log calls" do
        expect_no_issues subject, <<-'CRYSTAL'
          def handle
            work
          rescue ex
            Log.error { ex.inspect_with_backtrace }
            Log.error(backtrace: ex.backtrace) { "failed" }
            STDERR.puts ex.backtrace.join("\n")
            puts ex.backtrace
          end
          CRYSTAL
      end

      it "ignores a generic message" do
        expect_no_issues low, <<-CRYSTAL
          def handle(env)
            work
          rescue ex
            Log.error(exception: ex) { "failed" }
            env.response.print("Internal server error")
          end
          CRYSTAL
      end

      it "ignores a backtrace under a development guard" do
        expect_no_issues subject, <<-'CRYSTAL'
          def handle(env)
            work
          rescue ex
            if env.development?
              env.response.print(ex.backtrace.join("\n"))
            end
            error_report(500, "failed", backtrace: ex.backtrace?) unless Api.production?
            halt env, 500, ex.inspect_with_backtrace if show_exceptions
            body = Kemal.config.env == "development" ? ex.backtrace : nil
            response.print(body.to_s) if Kemal.config.env == "development"
          end
          CRYSTAL
      end

      it "ignores a backtrace of another exception" do
        expect_no_issues subject, <<-'CRYSTAL'
          def handle(env, other)
            work
          rescue ex
            env.response.print(other.backtrace.join("\n"))
          end
          CRYSTAL
      end
    end

    describe "messages" do
      it "ignores the message of a catch-all rescue by default" do
        expect_no_issues subject, <<-CRYSTAL
          def handle(env)
            work
          rescue ex
            env.response.print(ex.message)
          end
          CRYSTAL
      end

      it "flags the message of a catch-all rescue at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: soft
          def handle(env)
            work
          rescue ex
            env.response.print(ex.message)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags the message of a rescue typed as Exception" do
        expect_issue low, <<-'CRYSTAL', msg: soft
          def handle(env)
            work
          rescue ex : Exception
            halt env, 500, "Failed: #{ex.message}"
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags the exception itself in an interpolation" do
        expect_issue low, <<-'CRYSTAL', msg: soft
          def handle(env)
            work
          rescue ex
            env.response.print("Failed: #{ex}")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags the message in a serialised literal" do
        expect_issue low, <<-CRYSTAL, msg: soft
          def handle
            work
          rescue ex
            {error: ex.message}.to_json
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores the message of a typed rescue" do
        expect_no_issues low, <<-CRYSTAL
          def handle(env)
            work
          rescue ex : ArgumentError
            env.response.print(ex.message)
          end
          CRYSTAL
      end

      it "reports a backtrace at high confidence even with the message present" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(env)
            work
          rescue ex
            error_report(500, ex.message, backtrace: ex.backtrace)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "configuration" do
      it "accepts extra sinks" do
        rule = ExceptionDetailsInResponse.from_yaml("ExtraSinks: [reply]")
        expect_issue rule, <<-CRYSTAL, msg: high
          def handle
            work
          rescue ex
            reply(ex.backtrace)
          # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "accepts other development guards" do
        rule = ExceptionDetailsInResponse.from_yaml("DevelopmentGuards: [verbose]")
        expect_no_issues rule, <<-CRYSTAL
          def handle(env)
            work
          rescue ex
            env.response.print(ex.backtrace.join) if verbose
          end
          CRYSTAL
      end

      it "does not use the default guards when they are replaced" do
        rule = ExceptionDetailsInResponse.from_yaml("DevelopmentGuards: [verbose]")
        expect_issue rule, <<-CRYSTAL, msg: high
          def handle(env)
            work
          rescue ex
            env.response.print(ex.backtrace.join) if env.development?
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/handler_spec.cr"
          def handle(env)
            work
          rescue ex
            env.response.print(ex.backtrace.join)
          end
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro handler
            begin
              work
            rescue ex
              env.response.print(ex.backtrace.join)
            end
          end
          CRYSTAL
      end
    end
  end
end
