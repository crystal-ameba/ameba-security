require "../../../spec_helper"

module Ameba::Rule::Security
  describe CorsCredentialsWithAnyOrigin do
    msg = CorsCredentialsWithAnyOrigin::MSG
    wildcard = CorsCredentialsWithAnyOrigin::MSG_WILDCARD
    subject = CorsCredentialsWithAnyOrigin.new
    indirect = CorsCredentialsWithAnyOrigin::MSG_INDIRECT
    low = CorsCredentialsWithAnyOrigin.from_yaml("MinConfidence: Low")
    medium = CorsCredentialsWithAnyOrigin.from_yaml("MinConfidence: Medium")
    sourced = CorsCredentialsWithAnyOrigin.from_yaml("ExtraSources: [current_origin]")

    describe "echoed origin at high" do
      it "flags the origin header copied to the response" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def call(context)
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = context.request.headers["Origin"]
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Any origin is allowed with credentials; answer only origins from an allow-list
          end
          CRYSTAL
      end

      it "flags the origin set before the credentials" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def call(context)
            context.response.headers["Access-Control-Allow-Origin"] = context.request.headers["Origin"]?.to_s
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Any origin is allowed with credentials; answer only origins from an allow-list
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
          end
          CRYSTAL
      end

      it "follows a local that holds the origin" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def call(context)
            origin = context.request.headers["Origin"]
            headers = context.response.headers
            headers["Access-Control-Allow-Credentials"] = "true"
            headers["Access-Control-Allow-Origin"] = origin
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "matches header names without regard to case" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def call(context)
            context.response.headers["access-control-allow-credentials"] = "true"
            context.response.headers["ACCESS-CONTROL-ALLOW-ORIGIN"] = context.request.headers["Origin"]
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Any origin is allowed with credentials; answer only origins from an allow-list
          end
          CRYSTAL
      end

      it "flags headers set with add" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def call(context)
            context.response.headers.add("Access-Control-Allow-Credentials", "true")
            context.response.headers.add("Access-Control-Allow-Origin", context.request.headers["Origin"])
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Any origin is allowed with credentials; answer only origins from an allow-list
          end
          CRYSTAL
      end

      it "flags a hash literal of headers" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def call(context)
            context.response.headers.merge!({
              "Access-Control-Allow-Credentials" => "true",
              "Access-Control-Allow-Origin"      => context.request.headers["Origin"],
                                                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Any origin is allowed with credentials; answer only origins from an allow-list
            })
          end
          CRYSTAL
      end

      it "flags a block" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          after_all do |env|
            env.response.headers["Access-Control-Allow-Credentials"] = "true"
            env.response.headers["Access-Control-Allow-Origin"] = env.request.headers["Origin"]
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Any origin is allowed with credentials; answer only origins from an allow-list
          end
          CRYSTAL
      end

      it "uses the configured extra sources" do
        expect_issue sourced, <<-CRYSTAL, msg: msg
          def call(context)
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = current_origin
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Any origin is allowed with credentials; answer only origins from an allow-list
          end
          CRYSTAL
        expect_no_issues subject, <<-CRYSTAL
          def call(context)
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = current_origin
          end
          CRYSTAL
      end
    end

    describe "other forms of the write" do
      it "resolves the credentials value through a constant" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          CREDENTIALS = "true"

          def call(context)
            context.response.headers["Access-Control-Allow-Credentials"] = CREDENTIALS
            context.response.headers["Access-Control-Allow-Origin"] = context.request.headers["Origin"]
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "accepts true.to_s as the credentials value" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def call(context)
            context.response.headers["Access-Control-Allow-Credentials"] = true.to_s
            context.response.headers["Access-Control-Allow-Origin"] = context.request.headers["Origin"]
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a named tuple literal that holds both headers" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def call(context)
            context.response.headers.merge!({"Access-Control-Allow-Credentials": "true", "Access-Control-Allow-Origin": context.request.headers["Origin"]})
                                                                                                                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports a literal that holds both headers wherever it is written" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def options(request)
            headers = {
              "Access-Control-Allow-Credentials" => "true",
              "Access-Control-Allow-Origin"      => request.headers["Origin"],
                                                  # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            }
          end
          CRYSTAL
      end

      it "does not know set, which HTTP::Headers does not have" do
        expect_no_issues subject, <<-CRYSTAL
          def call(context)
            context.response.headers.set("Access-Control-Allow-Credentials", "true")
            context.response.headers.set("Access-Control-Allow-Origin", context.request.headers["Origin"])
          end
          CRYSTAL
      end

      it "ignores the headers of another object" do
        expect_no_issues subject, <<-CRYSTAL
          def call(context, settings)
            settings["Access-Control-Allow-Credentials"] = "true"
            settings["Access-Control-Allow-Origin"] = context.request.headers["Origin"]
          end
          CRYSTAL
      end

      it "reports an origin that went through a call the rule cannot see into at medium" do
        expect_no_issues subject, <<-CRYSTAL
          def call(context)
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = normalize(context.request.headers["Origin"])
          end
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: indirect
          def call(context)
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = normalize(context.request.headers["Origin"])
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "checked origin" do
      it "lowers a checked origin to medium" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          def call(context)
            origin = context.request.headers["Origin"]
            return unless origin.starts_with?("https://")
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = origin
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not flag an origin checked with includes?" do
        expect_no_issues subject, <<-CRYSTAL
          def call(context)
            origin = context.request.headers["Origin"]?
            if origin && ALLOWED.includes?(origin)
              context.response.headers["Access-Control-Allow-Credentials"] = "true"
              context.response.headers["Access-Control-Allow-Origin"] = origin
            end
          end
          CRYSTAL
      end

      it "does not flag an origin checked with ==" do
        expect_no_issues subject, <<-CRYSTAL
          def call(context)
            origin = context.request.headers["Origin"]
            return unless origin == "https://app.example"
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = origin
          end
          CRYSTAL
      end

      it "does not flag an origin checked with a method on it" do
        expect_no_issues subject, <<-CRYSTAL
          def call(context)
            origin = context.request.headers["Origin"]
            return unless origin.in?(ALLOWED) || origin.ends_with?(".example.com")
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = origin
          end
          CRYSTAL
      end

      it "does not flag an origin checked with a predicate of the project" do
        expect_no_issues subject, <<-CRYSTAL
          def call(context)
            origin = context.request.headers["Origin"]
            return unless origin_allowed?(origin)
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = origin
          end
          CRYSTAL
      end

      it "does not flag an origin that a predicate picks in the same expression" do
        expect_no_issues subject, <<-CRYSTAL
          def call(context)
            request_origin = context.request.headers["Origin"]
            context.response.headers["Access-Control-Allow-Origin"] = allowed_origin?(request_origin) ? request_origin : ""
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
          end
          CRYSTAL
      end

      it "reports an origin checked with a predicate at medium" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          def call(context)
            origin = context.request.headers["Origin"]
            return unless @policy.allows?(origin)
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = origin
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags an origin when the predicate is about another value" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def call(context)
            origin = context.request.headers["Origin"]
            return unless method_allowed?(context.request.method)
            return if origin.empty?
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = origin
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags an origin when the predicate comes after the write" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def call(context)
            origin = context.request.headers["Origin"]
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = origin
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            log_origin if origin_allowed?(origin)
          end
          CRYSTAL
      end

      it "does not flag an origin checked after a copy" do
        expect_no_issues subject, <<-CRYSTAL
          def call(context)
            origin = context.request.headers["Origin"]
            allowed = origin
            return unless ALLOWED.includes?(allowed)
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = origin
          end
          CRYSTAL
      end
    end

    describe "wildcard at low" do
      it "flags the wildcard at low" do
        expect_issue low, <<-CRYSTAL, msg: wildcard
          def call(context)
            context.response.headers["Access-Control-Allow-Origin"] = "*"
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
          end
          CRYSTAL
      end

      it "reports nothing by default" do
        expect_no_issues subject, <<-CRYSTAL
          def call(context)
            context.response.headers["Access-Control-Allow-Origin"] = "*"
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
          end
          CRYSTAL
      end
    end

    describe "exclusions" do
      it "does not flag credentials in a different method" do
        expect_no_issues low, <<-CRYSTAL
          def one(context)
            context.response.headers["Access-Control-Allow-Origin"] = context.request.headers["Origin"]
          end

          def two(context)
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
          end
          CRYSTAL
      end

      it "does not flag an origin without credentials" do
        expect_no_issues low, <<-CRYSTAL
          def call(context)
            context.response.headers["Access-Control-Allow-Origin"] = "*"
            context.response.headers["Access-Control-Allow-Origin"] = context.request.headers["Origin"]
          end
          CRYSTAL
      end

      it "does not flag credentials other than true" do
        expect_no_issues low, <<-CRYSTAL
          def call(context)
            context.response.headers["Access-Control-Allow-Credentials"] = "false"
            context.response.headers["Access-Control-Allow-Origin"] = "*"
          end
          CRYSTAL
      end

      it "does not flag a fixed origin" do
        expect_no_issues low, <<-CRYSTAL
          def call(context)
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = "https://app.example"
          end
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues low, <<-CRYSTAL, path: "src/thing_spec.cr"
          def call(context)
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = "*"
          end
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues low, <<-CRYSTAL
          macro cors
            context.response.headers["Access-Control-Allow-Credentials"] = "true"
            context.response.headers["Access-Control-Allow-Origin"] = "*"
          end
          CRYSTAL
      end
    end
  end
end
