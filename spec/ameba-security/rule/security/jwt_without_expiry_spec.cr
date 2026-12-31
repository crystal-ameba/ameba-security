require "../../../spec_helper"

module Ameba::Rule::Security
  describe JwtWithoutExpiry do
    msg = JwtWithoutExpiry::MSG
    may = JwtWithoutExpiry::MSG_MAY
    decoder = {"src/auth.cr" => "JWT.decode(token, key, JWT::Algorithm::HS256)"}
    subject = with_project(JwtWithoutExpiry.new, decoder)
    medium = with_project(JwtWithoutExpiry.from_yaml("MinConfidence: Medium"), decoder)

    describe "a literal payload" do
      it "flags a hash without exp" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          JWT.encode({"user_id" => user.id}, key, JWT::Algorithm::HS256)
                   # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a named tuple without exp" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          JWT.encode({id: user.id, iat: Time.utc.to_unix}, key, JWT::Algorithm::HS256)
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a namespaced receiver and a named payload" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          ::JWT.encode(payload: {"sub" => name}, key: key, algorithm: JWT::Algorithm::HS256)
                              # ^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a string, symbol or named tuple exp key" do
        expect_no_issues subject, <<-CRYSTAL
          JWT.encode({"sub" => name, "exp" => 1.hour.from_now.to_unix}, key, JWT::Algorithm::HS256)
          JWT.encode({:sub => name, :exp => 1.hour.from_now.to_unix}, key, JWT::Algorithm::HS256)
          JWT.encode({sub: name, exp: 1.hour.from_now.to_unix}, key, JWT::Algorithm::HS256)
          CRYSTAL
      end

      it "reports a hash with a key that is not a literal at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          JWT.encode({"sub" => name, claim => value}, key, JWT::Algorithm::HS256)
          CRYSTAL
        expect_issue medium, <<-CRYSTAL, msg: may
          JWT.encode({"sub" => name, claim => value}, key, JWT::Algorithm::HS256)
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "a payload held by a variable" do
      it "flags a variable assigned a literal without exp" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def token(user)
            payload = {"user_id" => user.id}
            JWT.encode(payload, key, JWT::Algorithm::HS256)
                     # ^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a copy of the literal" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def token(user)
            payload = {user_id: user.id}
            JWT.encode(payload.to_h, key, JWT::Algorithm::HS256)
                     # ^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows exp set on the variable later" do
        expect_no_issues subject, <<-CRYSTAL
          def token(user)
            payload = {"user_id" => user.id} of String => Int64
            payload["exp"] = 1.hour.from_now.to_unix
            JWT.encode(payload, key, JWT::Algorithm::HS256)
          end
          CRYSTAL
      end

      it "allows exp merged into the payload" do
        expect_no_issues medium, <<-CRYSTAL
          def token(user)
            payload = {"user_id" => user.id}
            payload = payload.merge({"exp" => 1.hour.from_now.to_unix})
            JWT.encode(payload, key, JWT::Algorithm::HS256)
            JWT.encode({"sub" => name}.merge({"exp" => 1.hour.from_now.to_unix}), key, JWT::Algorithm::HS256)
          end
          CRYSTAL
      end

      it "flags a payload that has exp on one branch only" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def token(user, remember)
            if remember
              payload = {"user_id" => user.id}
            else
              payload = {"user_id" => user.id, "exp" => 1.hour.from_now.to_unix}
            end
            JWT.encode(payload, key, JWT::Algorithm::HS256)
                     # ^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports a payload merged with a value from elsewhere at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          JWT.encode({"sub" => name}.merge(extra), key, JWT::Algorithm::HS256)
          CRYSTAL
        expect_issue medium, <<-CRYSTAL, msg: may
          JWT.encode({"sub" => name}.merge(extra), key, JWT::Algorithm::HS256)
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports keys set from a variable at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: may
          def token(claims)
            payload = {} of String => String
            claims.each { |name, value| payload[name] = value }
            JWT.encode(payload, key, JWT::Algorithm::HS256)
                     # ^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "a payload passed to the method" do
      it "flags the token when every caller in the file passes a literal without exp" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          class UserToken
            def self.generate(user : User) : String
              payload = {"user_id" => user.id}
              settings.stubbed_token || create_token(payload)
            end

            def self.create_token(payload)
              JWT.encode(payload, secret, JWT::Algorithm::HS256)
                       # ^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "follows a named argument and a receiver that is a type" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def sign(key, claims)
            JWT.encode(claims, key, JWT::Algorithm::HS256)
                     # ^^^^^^ error: %{msg}
          end

          Tokens.sign(claims: {"sub" => name}, key: key)
          CRYSTAL
      end

      it "allows the token when the callers pass exp" do
        expect_no_issues medium, <<-CRYSTAL
          def access(user)
            sign({"sub" => user.id, "exp" => 15.minutes.from_now.to_unix})
          end

          def sign(payload)
            JWT.encode(payload, secret, JWT::Algorithm::HS256)
          end
          CRYSTAL
      end

      it "allows the token when the method sets exp on the parameter" do
        expect_no_issues medium, <<-CRYSTAL
          def access(user)
            sign({"sub" => user.id})
          end

          def sign(payload)
            payload["exp"] = 15.minutes.from_now.to_unix
            JWT.encode(payload, secret, JWT::Algorithm::HS256)
          end
          CRYSTAL
      end

      it "reports the token at medium confidence when only some callers pass exp" do
        code = <<-CRYSTAL
          def access(user)
            sign({"sub" => user.id, "exp" => 15.minutes.from_now.to_unix})
          end

          def refresh(user)
            sign({"sub" => user.id})
          end

          def sign(payload)
            JWT.encode(payload, secret, JWT::Algorithm::HS256)
          end
          CRYSTAL
        expect_no_issues subject, code
        expect_issue medium, <<-CRYSTAL, msg: may
          def access(user)
            sign({"sub" => user.id, "exp" => 15.minutes.from_now.to_unix})
          end

          def refresh(user)
            sign({"sub" => user.id})
          end

          def sign(payload)
            JWT.encode(payload, secret, JWT::Algorithm::HS256)
                     # ^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not flag a parameter with no caller in the file" do
        expect_no_issues medium, <<-CRYSTAL
          def sign(payload)
            JWT.encode(payload, secret, JWT::Algorithm::HS256)
          end
          CRYSTAL
      end

      it "does not follow a call on a value" do
        expect_no_issues medium, <<-CRYSTAL
          def sign(payload)
            JWT.encode(payload, secret, JWT::Algorithm::HS256)
          end

          signer.sign({"sub" => name})
          CRYSTAL
      end
    end

    describe "a payload returned by a method" do
      it "flags a method of the class that returns a literal without exp" do
        expect_issue subject, <<-CRYSTAL, "src/token.cr", msg: msg
          class Token
            def to_h
              {:login => login, :uid => uid}
            end

            def to_s(key)
              JWT.encode to_h, key, JWT::Algorithm::HS256
                       # ^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "reads the variable that the method returns" do
        expect_issue subject, <<-CRYSTAL, "src/token.cr", msg: msg
          def token(user)
            JWT.encode(claims_for(user), key, JWT::Algorithm::HS256)
                     # ^^^^^^^^^^^^^^^^ error: %{msg}
          end

          def claims_for(user)
            claims = {"sub" => user.id}
            claims["iat"] = Time.utc.to_unix
            claims
          end
          CRYSTAL
      end

      it "follows a variable assigned the result" do
        expect_issue subject, <<-CRYSTAL, "src/token.cr", msg: msg
          def token(user)
            payload = Claims.for(user)
            JWT.encode(payload, key, JWT::Algorithm::HS256)
                     # ^^^^^^^ error: %{msg}
          end

          module Claims
            def self.for(user)
              {"sub" => user.id}
            end
          end
          CRYSTAL
      end

      it "allows a method that returns exp" do
        expect_no_issues medium, <<-CRYSTAL, "src/token.cr"
          def token(user)
            JWT.encode(claims_for(user), key, JWT::Algorithm::HS256)
            JWT.encode(with_expiry({"sub" => user.id}), key, JWT::Algorithm::HS256)
          end

          def claims_for(user)
            claims = {"sub" => user.id}
            claims["exp"] = 1.hour.from_now.to_unix
            claims
          end

          def with_expiry(claims)
            claims.merge({"exp" => 1.hour.from_now.to_unix})
          end
          CRYSTAL
      end

      it "does not flag a method that returns early, its parameter or another value" do
        expect_no_issues medium, <<-CRYSTAL, "src/token.cr"
          def token(user)
            JWT.encode(cached(user), key, JWT::Algorithm::HS256)
            JWT.encode(same(claims), key, JWT::Algorithm::HS256)
            JWT.encode(stored(user), key, JWT::Algorithm::HS256)
          end

          def cached(user)
            return @claims if @claims
            {"sub" => user.id}
          end

          def same(claims)
            claims
          end

          def stored(user)
            user.claims
          end
          CRYSTAL
      end

      it "reads the method that takes the arguments of the call" do
        expect_issue subject, <<-CRYSTAL, "src/token.cr", msg: msg
          class Session
            def claims
              {"sub" => id}
            end

            def claims(lifetime)
              {"sub" => id, "exp" => lifetime.from_now.to_unix}
            end

            def token
              JWT.encode(claims(1.hour), key, JWT::Algorithm::HS256)
              JWT.encode(claims, key, JWT::Algorithm::HS256)
                       # ^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "does not flag methods with the name that disagree about exp" do
        expect_no_issues medium, <<-CRYSTAL, "src/token.cr"
          def token(user)
            JWT.encode(Claims.for(user), key, JWT::Algorithm::HS256)
          end

          module Claims
            def self.for(user : Admin)
              {"sub" => user.id}
            end

            def self.for(user : Member)
              {"sub" => user.id, "exp" => 1.hour.from_now.to_unix}
            end
          end
          CRYSTAL
      end
    end

    describe "payloads the rule cannot read" do
      it "does not flag an object, a call or an instance variable" do
        expect_no_issues medium, <<-CRYSTAL
          def token(user)
            JWT.encode(user, key, JWT::Algorithm::HS256)
            JWT.encode(claims_for(user), key, JWT::Algorithm::HS256)
            JWT.encode(@payload, key, JWT::Algorithm::HS256)
            JWT.encode(Payload.new(user.id), key, JWT::Algorithm::HS256)
          end
          CRYSTAL
      end

      it "does not flag another encode" do
        expect_no_issues medium, <<-CRYSTAL
          Base64.encode({"sub" => name}.to_json)
          codec.encode({"sub" => name})
          CRYSTAL
      end

      it "does not flag an encode that gets no key" do
        expect_no_issues medium, <<-CRYSTAL
          JWT.encode({"sub" => name})
          JWT.encode(payload: {"sub" => name})
          CRYSTAL
      end
    end

    describe "a token that the project does not decode" do
      it "reports it at medium confidence" do
        expect_no_issues without_files(JwtWithoutExpiry.new), <<-CRYSTAL
          JWT.encode({"sub" => name}, key, JWT::Algorithm::HS256)
          CRYSTAL
        expect_issue without_files(JwtWithoutExpiry.from_yaml("MinConfidence: Medium")), <<-CRYSTAL, msg: msg
          JWT.encode({"sub" => name}, key, JWT::Algorithm::HS256)
                   # ^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags it when the same file decodes a token" do
        expect_issue without_files(JwtWithoutExpiry.new), <<-CRYSTAL, msg: msg
          JWT.encode({"sub" => name}, key, JWT::Algorithm::HS256)
                   # ^^^^^^^^^^^^^^^ error: %{msg}
          JWT.decode(token, key, JWT::Algorithm::HS256)
          CRYSTAL
      end
    end

    describe "an encoder of the project" do
      reported = ->(files : Hash(String, String)) do
        source = Ameba::Source.new(%(JWT.encode({"sub" => name}, key)), "src/login.cr")
        with_project(JwtWithoutExpiry.new, decoder.merge(files)).test(source)
        source.issues.map(&.message)
      end

      it "allows a call to the JWT.encode that the project declares" do
        reported.call({"src/jwt.cr" => "module JWT\n  def self.encode(payload, key)\n  end\nend\n"}).should be_empty
      end

      it "flags the call when the project declares no such method" do
        reported.call(Hash(String, String).new).should eq [msg]
      end
    end

    describe "options" do
      it "checks the receivers named in Receivers" do
        rule = with_project(JwtWithoutExpiry.from_yaml("Receivers: [Token]"), {"src/auth.cr" => "Token.decode(token)"})
        expect_issue rule, <<-CRYSTAL, msg: msg
          JWT.encode({"sub" => name}, key)
          Token.encode({"sub" => name}, key)
                     # ^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "accepts the claims named in ExpiryClaims" do
        rule = with_project(JwtWithoutExpiry.from_yaml("ExpiryClaims: [exp, expires_at]"), decoder)
        expect_no_issues rule, <<-CRYSTAL
          JWT.encode({"sub" => name, "expires_at" => deadline}, key, JWT::Algorithm::HS256)
          CRYSTAL
      end
    end

    it "does not look at spec files" do
      source = Ameba::Source.new(%(JWT.encode({"sub" => name}, key)), "spec/login_spec.cr")
      subject.test(source)
      source.issues.should be_empty
    end
  end
end
