require "../../../spec_helper"

module Ameba::Rule::Security
  describe TimingUnsafeComparison do
    msg = TimingUnsafeComparison::MSG
    msg_high = TimingUnsafeComparison::MSG_HIGH
    subject = TimingUnsafeComparison.new
    medium = TimingUnsafeComparison.from_yaml("MinConfidence: Medium")
    low = TimingUnsafeComparison.from_yaml("MinConfidence: Low")
    custom_names = TimingUnsafeComparison.from_yaml("MinConfidence: Low\nSecretNames: [pin]")
    custom_path = TimingUnsafeComparison.from_yaml("MinConfidence: Low\nIgnoredPathPattern: vendor")
    sourced = TimingUnsafeComparison.from_yaml("ExtraSources: [current_input]")

    describe "keyed digests" do
      it "flags a digest call compared with a value" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          bad = OpenSSL::HMAC.hexdigest(:sha256, key, body) != received
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a digest assigned to a local" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          expected = OpenSSL::HMAC.base64digest(:sha1, key, body)
          halt if expected == value
                # ^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a digest on the right side" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          bad = value == OpenSSL::HMAC.digest(:sha1, key, body)
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows two keyed digests" do
        expect_no_issues low, <<-CRYSTAL
          a = OpenSSL::HMAC.hexdigest(:sha256, key, one) == OpenSSL::HMAC.hexdigest(:sha256, key, two)
          CRYSTAL
      end

      it "allows a comparison with a literal" do
        expect_no_issues low, <<-CRYSTAL
          a = OpenSSL::HMAC.hexdigest(:sha256, key, body) == "abc"
          CRYSTAL
      end

      it "allows a comparison with a constant" do
        expect_no_issues low, <<-CRYSTAL
          a = OpenSSL::HMAC.hexdigest(:sha256, key, body) == EXPECTED
          CRYSTAL
      end
    end

    describe "plain digests" do
      it "flags a digest class call at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          bad = Digest::SHA256.hexdigest(input) == stored
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the result of a digest instance" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          digest = OpenSSL::Digest.new("SHA256")
          digest << input
          bad = digest.hexfinal != stored
              # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a digest assigned to a local" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          hashed = Digest::MD5.base64digest(input)
          bad = hashed == stored
              # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "is hidden by default" do
        expect_no_issues subject, <<-CRYSTAL
          bad = Digest::SHA256.hexdigest(input) == stored
          CRYSTAL
      end

      it "allows a checksum name on the other side" do
        expect_no_issues low, <<-CRYSTAL
          ok = Digest::SHA256.hexdigest(data) == file_checksum
          ok = Digest::SHA256.hexdigest(data) == etag
          ok = Digest::SHA1.hexdigest(data) == previous_e_tag
          ok = Digest::SHA256.hexdigest(data) == expected_sha256
          CRYSTAL
      end

      it "allows two digests" do
        expect_no_issues low, <<-CRYSTAL
          ok = Digest::SHA256.hexdigest(one) == Digest::SHA256.hexdigest(two)
          CRYSTAL
      end

      it "allows a comparison with a literal" do
        expect_no_issues low, <<-CRYSTAL
          ok = Digest::SHA256.hexdigest(data) == "abc"
          CRYSTAL
      end
    end

    describe "request data against a secret" do
      it "flags a header against an environment secret" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          get "/hook" do |context|
            auth = context.request.headers["Authorization"]?
            halt unless auth == ENV["HOOK_KEY"]
                      # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a request value against an interpolated secret" do
        expect_issue subject, <<-'CRYSTAL', msg: msg_high
          get "/hook" do |context|
            secret = ENV["HOOK_KEY"]?
            auth = context.request.headers["Authorization"]?
            halt unless auth == "Basic #{secret}"
                      # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a request value against an instance variable" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          def check(context)
            value = context.request.headers["X-Key"]?
            value == @key
          # ^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a request value against a constant" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          def check(context)
            value = context.params.query["key"]?
            value == API_KEY
          # ^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a decoded credential against a stored secret" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          def check(env)
            header = env.request.headers["Authorization"]
            id, client_secret = Base64.decode_string(header[6..]).split(':', 2)
            client_secret == record.client_secret
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows request data against a constant that is not a secret" do
        expect_no_issues low, <<-CRYSTAL
          def check(env)
            env.params.query["v"]? == VERSION
          end
          CRYSTAL
      end

      it "allows request data against another request value" do
        expect_no_issues low, <<-CRYSTAL
          def check(env)
            a = env.params.query["a"]?
            b = env.params.query["b"]?
            a == b
          end
          CRYSTAL
      end

      it "allows request data against a literal" do
        expect_no_issues low, <<-CRYSTAL
          def check(env)
            env.params.query["key"]? == "yes"
          end
          CRYSTAL
      end

      it "allows request metadata" do
        expect_no_issues low, <<-CRYSTAL
          def check(env)
            env.request.method == @method
            env.request.headers["Content-Type"]? == CONTENT_TYPE
          end
          CRYSTAL
      end

      it "allows presence checks" do
        expect_no_issues low, <<-CRYSTAL
          def check(env)
            env.params.query["key"]?.nil? == @key.nil?
          end
          CRYSTAL
      end
    end

    describe "names" do
      it "flags a secret name at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def check(token)
            stored.webhook_secret == token
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a suffix match" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def check(value)
            @csrf_token != value
          # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a literal key of an index call" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def check(value)
            params["api_key"]? == value
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags an interpolation holding a secret name" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          def check(value)
            value == "Basic #{password}"
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "is hidden by default" do
        expect_no_issues subject, <<-CRYSTAL
          def check(value)
            stored.webhook_secret == value
          end
          CRYSTAL
      end

      it "is hidden at medium confidence" do
        expect_no_issues medium, <<-CRYSTAL
          def check(value)
            stored.webhook_secret == value
          end
          CRYSTAL
      end

      it "uses configured names" do
        expect_issue custom_names, <<-CRYSTAL, msg: msg
          def check(value)
            stored.pin == value
          # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL

        expect_no_issues custom_names, <<-CRYSTAL
          def check(value)
            stored.token == value
          end
          CRYSTAL
      end

      it "allows literals, nil, symbols and constants" do
        expect_no_issues low, <<-CRYSTAL
          a = token == "abc"
          b = token != nil
          c = token == :none
          d = token == Kind::Secret
          e = secret == 1
          CRYSTAL
      end

      it "allows names ending in an excluded suffix" do
        expect_no_issues low, <<-CRYSTAL
          a = token.size == other.size
          b = token_type == other
          c = token.kind == other
          d = token_id == other
          e = token.line == other
          f = token.name == other
          g = token.nil? == other
          h = token.empty? == other
          CRYSTAL
      end

      it "allows a constant on the secret-named side" do
        expect_no_issues low, <<-CRYSTAL
          a = bytes[0, 4] == SIGNATURE
          CRYSTAL
      end

      it "allows the same name on both sides" do
        expect_no_issues low, <<-CRYSTAL
          a = items.select(&.token.==(token))
          b = entry.token == token
          CRYSTAL
      end

      it "flags the same name when one side is an instance variable" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def check(password)
            password == @password
          # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows unrelated names" do
        expect_no_issues low, <<-CRYSTAL
          a = user == other
          b = tokens == other
          CRYSTAL
      end

      it "skips lexer and parser files" do
        expect_no_issues low, <<-CRYSTAL, path: "src/parser/core.cr"
          bad = current == token
          CRYSTAL
      end

      it "uses the configured path pattern" do
        expect_no_issues custom_path, <<-CRYSTAL, path: "vendor/auth.cr"
          bad = current == token
          CRYSTAL

        expect_issue custom_path, <<-CRYSTAL, path: "src/parser.cr", msg: msg
          bad = current == token
              # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "highest level" do
      it "reports one issue at the highest level" do
        expect_issue low, <<-CRYSTAL, msg: msg_high
          bad = OpenSSL::HMAC.hexdigest(:sha256, key, body) == signature
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "exemptions" do
      it "allows methods that already compare in constant time" do
        expect_no_issues low, <<-CRYSTAL
          def check(token)
            return false unless Crypto::Subtle.constant_time_compare(a, token)
            @token == token
          end
          CRYSTAL
      end

      it "allows the equality operator definition" do
        expect_no_issues low, <<-CRYSTAL
          def ==(other)
            @token == other.token
          end
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues low, <<-CRYSTAL, path: "src/thing_spec.cr"
          bad = OpenSSL::HMAC.hexdigest(:sha256, key, body) != signature
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues low, <<-CRYSTAL
          macro check(value)
            {% if value == token %}{% end %}
          end
          CRYSTAL
      end

      it "allows comparisons with no secret in them" do
        expect_no_issues low, <<-CRYSTAL
          bad = a == b
          CRYSTAL
      end
    end

    describe "request sources" do
      it "flags a value from ExtraSources against an environment secret" do
        expect_issue sourced, <<-CRYSTAL, msg: msg_high
          auth = ctx.current_input
          halt unless auth == ENV["HOOK_KEY"]
                    # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag the value without ExtraSources" do
        expect_no_issues subject, <<-CRYSTAL
          auth = ctx.current_input
          halt unless auth == ENV["HOOK_KEY"]
          CRYSTAL
      end

      it "flags a routed parameter against an environment secret" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          @[Route::POST("/hook")]
          def hook(auth : String)
            halt unless auth == ENV["HOOK_KEY"]
                      # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end
  end
end
