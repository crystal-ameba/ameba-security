require "../../../spec_helper"

module Ameba::Rule::Security
  describe JwtUnverifiedDecode do
    no_algorithm = JwtUnverifiedDecode::MSG_NO_ALGORITHM
    no_verify = JwtUnverifiedDecode::MSG_NO_VERIFY
    no_validate = JwtUnverifiedDecode::MSG_NO_VALIDATE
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

    describe "verification turned off" do
      it "flags a lone decode at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: no_verify
          x = JWT.decode(token, key, JWT::Algorithm::HS256, verify: false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "hides the lone decode by default" do
        expect_no_issues subject, <<-CRYSTAL
          x = JWT.decode(token, key, JWT::Algorithm::HS256, verify: false)
          CRYSTAL
      end

      it "reports the verify shape instead of the missing algorithm" do
        expect_issue medium, <<-CRYSTAL, msg: no_verify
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

      it "keeps medium when the other decode also skips verification" do
        expect_issue medium, <<-CRYSTAL, msg: no_verify
          def run(token)
            a = JWT.decode(token, verify: false)
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            b = JWT.decode(other, verify: false)
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores verify set to true" do
        expect_no_issues low, <<-CRYSTAL
          x = JWT.decode(token, key, JWT::Algorithm::HS256, verify: true)
          CRYSTAL
      end

      it "ignores a verify value that is not a literal" do
        expect_no_issues low, <<-CRYSTAL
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
