require "../../../spec_helper"

module Ameba::Rule::Security
  describe ExceptionDetailsInResponse do
    high = ExceptionDetailsInResponse::MSG_BACKTRACE
    serialised = ExceptionDetailsInResponse::MSG_SERIALISED
    soft = ExceptionDetailsInResponse::MSG_MESSAGE
    guarded = ExceptionDetailsInResponse::MSG_GUARDED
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

      it "reports a backtrace given as a named argument at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          def handle
            work
          rescue ex
            error_report(500, "failed", backtrace: ex.backtrace)
          end
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: serialised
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

      it "flags a backtrace passed to a documented response helper" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle
            work
          rescue ex
            json({error: ex.backtrace})
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            plain_text ex.inspect_with_backtrace
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a backtrace passed to a helper of the context" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(env)
            work
          rescue ex
            env.text(ex.inspect_with_backtrace)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not treat any render-like name as a sink" do
        expect_no_issues subject, <<-CRYSTAL
          def handle
            work
          rescue ex
            render_error(500, ex.inspect_with_backtrace)
            reply(ex.backtrace)
          end
          CRYSTAL
      end

      it "finds a response by its declared type, its name or its position" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(res : HTTP::Server::Response)
            work
          rescue ex
            res.print(ex.backtrace.join)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL

        expect_issue subject, <<-CRYSTAL, msg: high
          get "/" do |ctx|
            work
          rescue ex
            ctx.response.output << ex.backtrace.join
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL

        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(env)
            out = env.response
            work
          rescue ex
            out.print(ex.backtrace.join)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores a write to an object that is not a response" do
        expect_no_issues subject, <<-CRYSTAL
          def handle(sink_io : IO)
            work
          rescue ex
            sink_io.print(ex.backtrace.join)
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

      it "ignores the structured form of the logger" do
        expect_no_issues medium, <<-CRYSTAL
          LOG = Log.for("app")

          def handle
            work
          rescue ex
            Log.error &.emit("failed", backtrace: ex.backtrace?)
            LOG.error &.emit("failed", backtrace: ex.backtrace?)
            log = Log.for("job")
            log.warn { "failed" }
            log.error &.emit("failed", backtrace: ex.backtrace)
            Log.for("x").error &.emit("failed", backtrace: ex.backtrace)
          end
          CRYSTAL
      end

      it "treats the names of the logger property as a convention" do
        expect_no_issues medium, <<-CRYSTAL
          def handle
            work
          rescue ex
            logger.error(backtrace: ex.backtrace)
          end
          CRYSTAL

        rule = ExceptionDetailsInResponse.from_yaml("{MinConfidence: Medium, LoggerNames: [audit]}")
        expect_no_issues rule, <<-CRYSTAL
          def handle
            work
          rescue ex
            audit.error(backtrace: ex.backtrace)
          end
          CRYSTAL
        expect_issue rule, <<-CRYSTAL, msg: serialised
          def handle
            work
          rescue ex
            logger.error(backtrace: ex.backtrace)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not treat a count of frames as detail" do
        expect_no_issues low, <<-CRYSTAL
          def handle(env)
            work
          rescue ex
            env.response.print(ex.backtrace.size)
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

      it "reports a backtrace under a setting at medium confidence" do
        expect_no_issues subject, <<-'CRYSTAL'
          def handle(env)
            work
          rescue ex
            env.response.print(ex.backtrace.join("\n")) if Settings.verbose
            halt env, 500, ex.inspect_with_backtrace unless production?
          end
          CRYSTAL

        expect_issue medium, <<-'CRYSTAL', msg: guarded
          def handle(env)
            work
          rescue ex
            if Settings.verbose
              env.response.print(ex.backtrace.join("\n"))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: guarded
          def handle(env)
            work
          rescue ex
            halt env, 500, ex.inspect_with_backtrace unless production?
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "keeps the level when the condition involves the exception or request data" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(env)
            work
          rescue ex
            env.response.print(ex.backtrace.join) if ex.is_a?(IO::Error)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL

        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(env)
            work
          rescue ex
            env.response.print(ex.backtrace.join) if env.params.query["debug"]?
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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

      it "flags inspect and the cause of a catch-all rescue" do
        expect_issue low, <<-CRYSTAL, msg: soft
          def handle(env)
            work
          rescue ex
            env.response.print(ex.inspect)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            env.response.print(ex.cause.try(&.message))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "finds the catch-all type by its full name only" do
        expect_no_issues low, <<-CRYSTAL
          def handle(env)
            work
          rescue ex : Api::Exception
            env.response.print(ex.message)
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

      it "reports a backtrace at the level of its sink even with the message present" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(env)
            work
          rescue ex
            halt env, 500, ex.message, ex.backtrace
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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

      it "accepts extra sources for conditions" do
        rule = ExceptionDetailsInResponse.from_yaml("ExtraSources: [current_flags]")
        expect_issue rule, <<-CRYSTAL, msg: high
          def handle(env)
            work
          rescue ex
            env.response.print(ex.backtrace.join) if current_flags.debug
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

    describe "conditions on request data under a parameters name" do
      it "keeps the level for a condition on the accessor of the framework" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def handle(env)
            work
          rescue ex
            env.response.print(ex.backtrace.join) if params["debug"]?
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "treats a condition on an argument called params as a guard" do
        expect_no_issues subject, <<-CRYSTAL
          def handle(env, params)
            work
          rescue ex
            env.response.print(ex.backtrace.join) if params["debug"]?
          end
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: guarded
          def handle(env, params)
            work
          rescue ex
            env.response.print(ex.backtrace.join) if params["debug"]?
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "conditions on a member that the project declares as a boolean" do
      it "keeps the level, because the visitor sets it" do
        rule = with_project(ExceptionDetailsInResponse.new, {"src/settings.cr" => "class Settings\n  property debug : Bool\nend"})
        expect_issue rule, <<-CRYSTAL, msg: high
          def handle(env)
            debug = params.debug
            work
          rescue ex
            env.response.print(ex.backtrace.join) if debug
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end
  end
end
