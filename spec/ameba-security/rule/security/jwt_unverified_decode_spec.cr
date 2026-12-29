require "../../../spec_helper"

module Ameba::Rule::Security
  describe JwtUnverifiedDecode do
    no_algorithm = JwtUnverifiedDecode::MSG_NO_ALGORITHM
    no_verify = JwtUnverifiedDecode::MSG_NO_VERIFY
    no_validate = JwtUnverifiedDecode::MSG_NO_VALIDATE
    unsigned = JwtUnverifiedDecode::MSG_UNSIGNED
    unknown = JwtUnverifiedDecode::MSG_UNKNOWN
    may_skip = JwtUnverifiedDecode::MSG_MAY_SKIP
    subject = JwtUnverifiedDecode.new
    medium = JwtUnverifiedDecode.from_yaml("MinConfidence: Medium")
    low = JwtUnverifiedDecode.from_yaml("MinConfidence: Low")
    receivers = JwtUnverifiedDecode.from_yaml("Receivers: [Token]")

    describe "missing algorithm" do
      it "flags a decode with only the token" do
        expect_issue subject, <<-CRYSTAL, msg: no_algorithm
          x = JWT.decode(token)
            # ^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a decode with a key and no algorithm" do
        expect_issue subject, <<-CRYSTAL, msg: no_algorithm
          x = JWT.decode(token, key)
            # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the block form without an algorithm" do
        expect_issue subject, <<-CRYSTAL, msg: no_algorithm
          x = JWT.decode(token) do |payload, header|
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            key_for(header)
          end
          CRYSTAL
      end

      it "flags a namespaced receiver" do
        expect_issue subject, <<-CRYSTAL, msg: no_algorithm
          x = ::JWT.decode(token, key)
            # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a positional algorithm" do
        expect_no_issues subject, <<-CRYSTAL
          x = JWT.decode(token, key, JWT::Algorithm::HS256)
          CRYSTAL
      end

      it "allows a named algorithm" do
        expect_no_issues subject, <<-CRYSTAL
          x = JWT.decode(token, key, algorithm: JWT::Algorithm::RS256)
          CRYSTAL
      end

      it "allows the block form with the algorithm as second argument" do
        expect_no_issues subject, <<-CRYSTAL
          x = JWT.decode(token, JWT::Algorithm::RS256) do |header|
            key_for(header)
          end
          CRYSTAL
      end

      it "allows the block form with a named algorithm" do
        expect_no_issues subject, <<-CRYSTAL
          x = JWT.decode(token, algorithm: JWT::Algorithm::RS256) do |header|
            key_for(header)
          end
          CRYSTAL
      end

      it "allows a block argument with the algorithm as second argument" do
        expect_no_issues subject, <<-CRYSTAL
          x = JWT.decode(token, JWT::Algorithm::RS256, &key_lookup)
          CRYSTAL
      end

      it "flags a block argument with only the token" do
        expect_issue subject, <<-CRYSTAL, msg: no_algorithm
          x = JWT.decode(token, &key_lookup)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "ignores other receivers" do
        expect_no_issues subject, <<-CRYSTAL
          x = Base64.decode(token)
          y = decode(token)
          z = other.decode(token)
          CRYSTAL
      end

      it "ignores a longer receiver path" do
        expect_no_issues subject, <<-CRYSTAL
          x = App::JWT.decode(token)
          CRYSTAL
      end

      it "ignores other methods on the receiver" do
        expect_no_issues subject, <<-CRYSTAL
          x = JWT.encode(payload, key, JWT::Algorithm::HS256)
          CRYSTAL
      end
    end

    describe "unsigned tokens" do
      it "flags the algorithm None" do
        expect_issue subject, <<-CRYSTAL, msg: unsigned
          x = JWT.decode(token, key, JWT::Algorithm::None)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a named algorithm None" do
        expect_issue subject, <<-CRYSTAL, msg: unsigned
          x = JWT.decode(token, key, algorithm: ::JWT::Algorithm::None)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the algorithm None in the block form" do
        expect_issue subject, <<-CRYSTAL, msg: unsigned
          x = JWT.decode(token, JWT::Algorithm::None) { |header| key_for(header) }
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows another algorithm with the same last name" do
        expect_no_issues subject, <<-CRYSTAL
          x = JWT.decode(token, key, Other::Algorithm::None)
          CRYSTAL
      end
    end

    describe "calls with a splat" do
      it "reports a splat without an algorithm at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: unknown
          x = JWT.decode(token, *rest)
            # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_no_issues subject, <<-CRYSTAL
          x = JWT.decode(token, *rest)
          CRYSTAL
      end

      it "allows a splat next to a pinned algorithm" do
        expect_no_issues low, <<-CRYSTAL
          x = JWT.decode(token, key, JWT::Algorithm::HS256, **options)
          CRYSTAL
      end
    end

    describe "aliases of the receiver" do
      it "follows an alias defined in the file" do
        expect_issue subject, <<-CRYSTAL, msg: no_algorithm
          alias Tok = JWT
          x = Tok.decode(token, key)
            # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "follows a constant defined in the file" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          Tok = JWT
          x = Tok.decode(token, key, JWT::Algorithm::HS256, verify: false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not follow an alias of another type" do
        expect_no_issues subject, <<-CRYSTAL
          alias Tok = Other::Codec
          x = Tok.decode(token, key)
          CRYSTAL
      end
    end

    describe "verification turned off" do
      it "flags a literal verify false at the default level" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          x = JWT.decode(token, key, JWT::Algorithm::HS256, verify: false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports the verify shape instead of the missing algorithm" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          x = JWT.decode(token, verify: false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "lowers the level when the method also verifies" do
        source = <<-CRYSTAL
          def run(token)
            peek = JWT.decode(token, verify: false)
            JWT.decode(token, key(peek), JWT::Algorithm::HS256)
          end
          CRYSTAL

        expect_no_issues medium, source
        expect_issue low, <<-CRYSTAL, msg: no_verify
          def run(token)
            peek = JWT.decode(token, verify: false)
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            JWT.decode(token, key(peek), JWT::Algorithm::HS256)
          end
          CRYSTAL
      end

      it "keeps the level when the other decode also skips verification" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          def run(token)
            a = JWT.decode(token, verify: false)
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            b = JWT.decode(other, verify: false)
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "keeps the level when the other decode is for another token" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          def run(token, other)
            peek = JWT.decode(token, verify: false)
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            JWT.decode(other, key, JWT::Algorithm::HS256)
          end
          CRYSTAL
      end

      it "lowers the level for the token that a local variable holds" do
        expect_no_issues medium, <<-CRYSTAL
          def run(request)
            token = request.headers["X-Token"]
            peek = JWT.decode(token, verify: false)
            JWT.decode(request.headers["X-Token"], key, JWT::Algorithm::HS256)
          end
          CRYSTAL
      end

      it "does not lower the level for a decode in another method outside any type" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          def peek(token)
            x = JWT.decode(token, verify: false)
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end

          def verified(token)
            JWT.decode(token, key, JWT::Algorithm::HS256)
          end
          CRYSTAL
      end

      it "does not lower the level of a route when a method outside any type verifies" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          get "/peek" do |env|
            JWT.decode(env.params.query["token"], verify: false).to_s
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end

          def verified(token)
            JWT.decode(token, key, JWT::Algorithm::HS256)
          end
          CRYSTAL
      end

      %w[class struct module].each do |keyword|
        it "reports medium confidence when another method of the same #{keyword} verifies" do
          source = <<-CRYSTAL
            #{keyword} Sessions
              def issuer(token)
                x = JWT.decode(token, verify: false)
              end

              private def claims(value)
                JWT.decode(value, key, JWT::Algorithm::HS256)
              end
            end
            CRYSTAL

          expect_no_issues subject, source
          expect_issue medium, <<-CRYSTAL, msg: no_verify
            #{keyword} Sessions
              def issuer(token)
                x = JWT.decode(token, verify: false)
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              end

              private def claims(value)
                JWT.decode(value, key, JWT::Algorithm::HS256)
              end
            end
            CRYSTAL
        end
      end

      it "does not lower the level for a decode in another class" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          class Reader
            def claims(token)
              x = JWT.decode(token, verify: false)
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end

          class Verifier
            def claims(token)
              JWT.decode(token, key, JWT::Algorithm::HS256)
            end
          end
          CRYSTAL
      end

      it "does not lower the level for a decode in a nested class" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          class Sessions
            class Verifier
              def claims(token)
                JWT.decode(token, key, JWT::Algorithm::HS256)
              end
            end

            def claims(token)
              x = JWT.decode(token, verify: false)
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "does not lower the level for a decode in the outer class" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          class Sessions
            def claims(token)
              JWT.decode(token, key, JWT::Algorithm::HS256)
            end

            class Reader
              def claims(token)
                x = JWT.decode(token, verify: false)
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              end
            end
          end
          CRYSTAL
      end

      it "does not lower the level of a method outside any type for a decode in a class" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          class Verifier
            def claims(token)
              JWT.decode(token, key, JWT::Algorithm::HS256)
            end
          end

          def claims(token)
            x = JWT.decode(token, verify: false)
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not lower the level of a class for a decode outside any type" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          class Reader
            def claims(token)
              x = JWT.decode(token, verify: false)
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end

          def claims(token)
            JWT.decode(token, key, JWT::Algorithm::HS256)
          end
          CRYSTAL
      end

      it "does not lower the level when the other decode of the class does not verify" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify, no_algorithm: no_algorithm, unsigned: unsigned
          class Sessions
            def issuer(token)
              x = JWT.decode(token, verify: false)
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end

            def subject(token)
              x = JWT.decode(token, key, JWT::Algorithm::HS256, verify: false)
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end

            def claims(token)
              x = JWT.decode(token, key)
                # ^^^^^^^^^^^^^^^^^^^^^^ error: %{no_algorithm}
            end

            def header(token)
              x = JWT.decode(token, key, JWT::Algorithm::None)
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{unsigned}
            end

            def body(text)
              Base64.decode(text)
            end
          end
          CRYSTAL
      end

      it "does not lower the level when the other decode of the class may skip verification" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          class Sessions
            def issuer(token)
              x = JWT.decode(token, verify: false)
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end

            def claims(token, flag)
              JWT.decode(token, key, JWT::Algorithm::HS256, verify: flag)
            end
          end
          CRYSTAL
      end

      ["JWT.decode(token, nil, \"none\")", "JWT.decode(token, key, algorithm)", "JWT.decode(token, *options)"].each do |other|
        it "does not lower the level when the other decode of the class is `#{other}`" do
          expect_issue subject, <<-CRYSTAL, msg: no_verify
            class Sessions
              def issuer(token)
                x = JWT.decode(token, verify: false)
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              end

              def claims(token)
                #{other}
              end
            end
            CRYSTAL
        end
      end

      it "keeps the level of an unsigned token and a missing algorithm when the class verifies" do
        expect_issue subject, <<-CRYSTAL, no_algorithm: no_algorithm, unsigned: unsigned
          class Sessions
            def claims(token)
              JWT.decode(token, key, JWT::Algorithm::HS256)
            end

            def issuer(token)
              x = JWT.decode(token, key)
                # ^^^^^^^^^^^^^^^^^^^^^^ error: %{no_algorithm}
            end

            def header(token)
              x = JWT.decode(token, key, JWT::Algorithm::None)
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{unsigned}
            end
          end
          CRYSTAL
      end

      it "does not lower the level when the other decode is unsigned" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify, unsigned: unsigned
          def run(token)
            x = JWT.decode(token, verify: false)
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            y = JWT.decode(token, key, JWT::Algorithm::None)
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{unsigned}
          end
          CRYSTAL
      end

      it "ignores verify set to true" do
        expect_no_issues low, <<-CRYSTAL
          x = JWT.decode(token, key, JWT::Algorithm::HS256, verify: true)
          CRYSTAL
      end

      it "flags a positional verify false" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          x = JWT.decode(token, key, JWT::Algorithm::HS256, false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a positional verify false in the block form" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          x = JWT.decode(token, JWT::Algorithm::HS256, false) do |header|
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            key_for(header)
          end
          CRYSTAL
      end

      it "does not read a position after a splat" do
        expect_no_issues low, <<-CRYSTAL
          x = JWT.decode(token, key, JWT::Algorithm::HS256, *rest)
          CRYSTAL
      end

      it "reports a verify value that is not a literal at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: may_skip
          x = JWT.decode(token, key, JWT::Algorithm::HS256, verify: flag)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_no_issues medium, <<-CRYSTAL
          x = JWT.decode(token, key, JWT::Algorithm::HS256, verify: flag)
          CRYSTAL
      end
    end

    describe "claims validation turned off" do
      it "flags validate false at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: no_validate
          x = JWT.decode(token, key, JWT::Algorithm::HS256, validate: false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a positional validate false at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: no_validate
          x = JWT.decode(token, key, JWT::Algorithm::HS256, true, false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "hides validate false at medium confidence" do
        expect_no_issues medium, <<-CRYSTAL
          x = JWT.decode(token, key, JWT::Algorithm::HS256, validate: false)
          CRYSTAL
      end

      it "prefers the verify message when both are off" do
        expect_issue low, <<-CRYSTAL, msg: no_verify
          x = JWT.decode(token, key, JWT::Algorithm::HS256, verify: false, validate: false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports the missing algorithm at high confidence" do
        expect_issue subject, <<-CRYSTAL, msg: no_algorithm
          x = JWT.decode(token, key, validate: false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "properties" do
      it "uses the configured receivers" do
        expect_issue receivers, <<-CRYSTAL, msg: no_algorithm
          x = Token.decode(token)
            # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_no_issues receivers, <<-CRYSTAL
          x = JWT.decode(token)
          CRYSTAL
      end
    end

    describe "a token that is verified in another way" do
      it "reads a token passed by name" do
        expect_no_issues medium, <<-CRYSTAL
          def run(token)
            header = JWT.decode(token: token, verify: false)[1]
            JWT.decode(token: token, key: key(header), algorithm: JWT::Algorithm::RS256)
          end
          CRYSTAL
      end

      it "lowers the level when a key set validates the same token" do
        expect_no_issues medium, <<-CRYSTAL
          def run(token)
            claims, header = JWT.decode(token, verify: false)
            keys.validate(token, issuer: issuer)
          end
          CRYSTAL
      end

      it "keeps the level when the key set validates another token" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          def run(token, other)
            claims, header = JWT.decode(token, verify: false)
                           # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            keys.validate(other)
          end
          CRYSTAL
      end

      it "keeps the level for a validate call without a receiver" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          def run(token)
            claims, header = JWT.decode(token, verify: false)
                           # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            validate(token)
          end
          CRYSTAL
      end
    end

    describe "a call that keeps only the header" do
      it "reports the header taken by index at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          header = JWT.decode(token, verify: false)[1]
          CRYSTAL
        expect_issue medium, <<-CRYSTAL, msg: no_verify
          header = JWT.decode(token, verify: false)[1]
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports an unused payload at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          _, header = JWT.decode(token, verify: false)
          _payload, kept = JWT.decode(token, verify: false)
          CRYSTAL
      end

      it "keeps the level when the payload is taken" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          payload = JWT.decode(token, verify: false)[0]
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          claims, _ = JWT.decode(token, verify: false)
                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "an ID token from the provider" do
      it "reports a token read from the token response at medium confidence" do
        code = <<-CRYSTAL
          def callback(code)
            response = Provider.exchange_code(code)
            email = JWT.decode(response["id_token"].to_s, verify: false, validate: false).first["email"]
          end
          CRYSTAL
        expect_no_issues subject, code
        medium.catch(Ameba::Source.new(code, "src/login.cr")).issues.map(&.message).should eq [no_verify]
      end

      it "finds the name in a member, a property and a local" do
        expect_no_issues subject, <<-CRYSTAL
          def user(token)
            JWT.decode(token.id_token, verify: false)
            JWT.decode(id_token, verify: false, validate: false)
            raw = @id_token
            JWT.decode(raw, verify: false)
          end
          CRYSTAL
      end

      it "flags an ID token that arrives in the request" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          post "/login" do |env|
            JWT.decode(env.params.body["id_token"], verify: false)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags another token of the response" do
        expect_issue subject, <<-CRYSTAL, msg: no_verify
          def callback(code)
            response = Provider.exchange_code(code)
            JWT.decode(response["access_token"].to_s, verify: false)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "a decoder of the project" do
      reported = ->(code : String, files : Hash(String, String)) do
        source = Ameba::Source.new(code, "src/login.cr")
        with_project(JwtUnverifiedDecode.new, files).test(source)
        source.issues.map(&.message)
      end
      own = {"src/jwt.cr" => "module JWT\n  def self.decode(token : String)\n    token.split('.')\n  end\nend\n"}

      it "allows a call to the JWT.decode that the project declares" do
        reported.call("header, payload = JWT.decode(token)", own).should be_empty
      end

      it "lowers the level when a method of the project verifies the token" do
        verifier = {"src/verifier.cr" => "def checked(token, key)\n  JWT.decode(token, key, JWT::Algorithm::HS256)\nend\n"}
        code = "def run(token)\n  claims, header = JWT.decode(token, verify: false)\n  checked(token, key)\nend\n"
        reported.call(code, verifier).should be_empty
      end

      it "keeps the level when the method of the project does not verify" do
        reader = {"src/reader.cr" => "def checked(token, key)\n  JWT.decode(token, verify: false)\nend\n"}
        code = "def run(token)\n  claims, header = JWT.decode(token, verify: false)\n  checked(token, key)\nend\n"
        reported.call(code, reader).should eq [no_verify]
      end

      it "flags the call when the project declares no such method" do
        reported.call("JWT.decode(token)", Hash(String, String).new).should eq [no_algorithm]
        reported.call("JWT.decode(token)", {"src/jwt.cr" => "module Codec\n  def self.decode(token : String)\n  end\nend\n"}).should eq [no_algorithm]
      end
    end

    describe "skipped code" do
      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/thing_spec.cr"
          x = JWT.decode(token)
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro run
            JWT.decode(token)
          end
          CRYSTAL
      end
    end
  end
end
