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
          expected = OpenSSL::HMAC.hexdigest(:sha1, key, body)
          halt if expected == value
                # ^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the Base64 form of a digest" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          expected = Base64.strict_encode(OpenSSL::HMAC.digest(:sha1, key, body))
          halt if expected == value
                # ^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the hex string of a digest" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          bad = OpenSSL::HMAC.digest(:sha256, key, body).hexstring != received
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows an encoded value that is no digest" do
        expect_no_issues subject, <<-CRYSTAL
          same = Base64.strict_encode(body) == Base64.strict_encode(other)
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

    describe "a keyed digest compared with a stored digest" do
      it "reports a member of a looked-up record at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          def check(id, secret)
            record = ApiKey.find!(id)
            halt if record.digest != OpenSSL::HMAC.hexdigest(:sha512, secret, id)
          end
          CRYSTAL
        expect_issue medium, <<-CRYSTAL
          def check(id, secret)
            record = find?(id)
            return if record.nil?
            ok = record.digest == OpenSSL::HMAC.hexdigest(:sha512, secret, id)
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: #{msg}
          end
          CRYSTAL
      end

      it "reads the member through a local" do
        expect_no_issues subject, <<-CRYSTAL
          def check(id, secret)
            record = ApiKey.find_by(id: id).not_nil!
            stored = record.digest
            expected = OpenSSL::HMAC.hexdigest(:sha512, secret, id)
            halt unless expected == stored
          end
          CRYSTAL
      end

      it "keeps the level for a member of a value that no lookup returned" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          def check(entry, key, body)
            expected = OpenSSL::HMAC.hexdigest(:sha256, key, body)
            halt unless expected == entry.digest
                      # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reads the lookup methods from the configuration" do
        rule = TimingUnsafeComparison.from_yaml("LookupMethods: [load]")
        expect_no_issues rule, <<-CRYSTAL
          def check(id, secret)
            record = Store.load(id)
            halt if record.digest != OpenSSL::HMAC.hexdigest(:sha512, secret, id)
          end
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

      it "does not take a digest type from its last name only" do
        expect_no_issues medium, <<-CRYSTAL
          bad = Other::Digest::SHA256.hexdigest(input) == stored
          CRYSTAL
      end

      it "reports a word that only contains a checksum word" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          bad = Digest::SHA256.hexdigest(data) == assumption
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "uses the configured checksum names" do
        rule = TimingUnsafeComparison.from_yaml("MinConfidence: Medium\nChecksumNames: [stamp]")
        expect_no_issues rule, <<-CRYSTAL
          ok = Digest::SHA256.hexdigest(data) == file_stamp
          CRYSTAL
        expect_issue rule, <<-CRYSTAL, msg: msg
          ok = Digest::SHA256.hexdigest(data) == file_checksum
             # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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

      it "flags a request value against a user name from the environment" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          get "/admin" do |env|
            halt unless env.params.query["user"] == ENV["ADMIN_USERNAME"]
                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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

      it "flags a request value against an instance variable with a secret name" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          def check(context)
            value = context.request.headers["X-Key"]?
            value == @api_key
          # ^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows an instance variable that is no evidence of a secret" do
        expect_no_issues low, <<-CRYSTAL
          def check(context)
            value = context.request.body
            value == @expected
          end
          CRYSTAL
      end

      it "flags a request value with a secret name against an instance variable" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          def check(context)
            context.params.query["token"]? == @expected
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "treats the credential headers of HTTP as secrets" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          def check(context)
            context.request.headers["Authorization"]? == @expected
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          def check(context)
            value = context.request.headers["proxy-authorization"]?
            value == @expected
          # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
        expect_no_issues low, <<-CRYSTAL
          def check(context)
            context.request.headers["X-Request-Origin"]? == @expected
          end
          CRYSTAL
      end

      it "reports a value that passed through a method at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          def check(context)
            sign(context.params.query["a"]?) == ENV["HOOK_KEY"]
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
        expect_no_issues subject, <<-CRYSTAL
          def check(context)
            sign(context.params.query["a"]?) == ENV["HOOK_KEY"]
          end
          CRYSTAL
      end

      it "flags a value read from the environment by an alias of ENV" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          Settings = ENV
          def check(context)
            context.params.query["a"]? == Settings["HOOK_KEY"]
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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

      it "flags a request value against the secret of a record found by a request value" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          @[AC::Route::POST("/hook")]
          def hook(id : String, secret : String)
            record = Record.find(id)
            halt unless record.hook_secret == secret
                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows a request value against a value built from other request data" do
        expect_no_issues medium, <<-CRYSTAL
          def check(env)
            env.params.query["password_confirmation"]? == normalize(env.params.query["password"]?)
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

      it "allows a credential header against a literal" do
        expect_no_issues low, <<-CRYSTAL
          def check(context)
            context.request.headers["Authorization"]? == nil
            context.request.headers["Authorization"]? == ""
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
            stored.session_secret == token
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

      it "finds a name by its words" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def check(value)
            stored.dbToken == value
          # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
        expect_no_issues low, <<-CRYSTAL
          def check(value)
            stored.tokenizer == value
            stored.passenger == value
          end
          CRYSTAL
      end

      it "flags a literal key of an index call" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def check(value)
            options["api_key"]? == value
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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
            stored.session_secret == value
          end
          CRYSTAL
      end

      it "is hidden at medium confidence" do
        expect_no_issues medium, <<-CRYSTAL
          def check(value)
            stored.session_secret == value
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

      it "uses the configured not secret names" do
        rule = TimingUnsafeComparison.from_yaml("MinConfidence: Low\nNotSecretNames: [handle]")
        expect_no_issues rule, <<-CRYSTAL
          a = token_handle == other
          CRYSTAL
        expect_issue rule, <<-CRYSTAL, msg: msg
          a = token_type == other
            # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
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

      it "allows names ending in email, issuer or audience" do
        expect_no_issues low, <<-CRYSTAL
          a = guest_token_email == guest
          b = token_issuer == expected
          c = claims["token_audience"] == expected
          CRYSTAL
      end

      it "flags a secret of an email address, an issuer or an audience" do
        expect_issue low, <<-CRYSTAL, msg: msg
          a = email_token == value
            # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          b = issuer_signature == value
            # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          c = headers["audience-token"] == value
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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
        expect_no_issues low, <<-CRYSTAL, path: "src/parser/rules.cr"
          bad = current == token
          CRYSTAL
      end

      it "checks a file named after a token" do
        expect_issue low, <<-CRYSTAL, path: "src/auth/token.cr", msg: msg
          bad = current == token
              # ^^^^^^^^^^^^^^^^ error: %{msg}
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
      it "allows the comparison of the values that are compared in constant time" do
        expect_no_issues low, <<-CRYSTAL
          def check(token)
            return false unless Crypto::Subtle.constant_time_compare(@token, token)
            @token == token
          end
          CRYSTAL
      end

      it "follows a local and a slice conversion in the safe call" do
        expect_no_issues low, <<-CRYSTAL
          def check(value)
            expected = OpenSSL::HMAC.hexdigest(:sha256, key, body)
            return false unless Crypto::Subtle.constant_time_compare(expected.to_slice, value.to_slice)
            expected == value
          end
          CRYSTAL
      end

      it "does not exempt another comparison in the same method" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def check(token, other)
            return false unless Crypto::Subtle.constant_time_compare(@token, token)
            x = @token == other
              # ^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not take a safe call of another type" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def check(token)
            Other::Subtle.constant_time_compare(@token, token)
            x = @token == token
              # ^^^^^^^^^^^^^^^ error: %{msg}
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
          @[AC::Route::POST("/hook")]
          def hook(auth : String)
            halt unless auth == ENV["HOOK_KEY"]
                      # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "request data under a parameters name" do
      it "flags a request value against the result of a call on an argument called params" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          class Check
            def ok?(params, env)
              env.request.headers["X-Token"] == expected_token(params["token"])
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end
    end

    describe "a constant that holds a text literal" do
      it "reports the comparison at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          MARKER_TOKEN = "set-password"
          halt if env.params.url["token"] == MARKER_TOKEN
          CRYSTAL
        expect_issue medium, <<-CRYSTAL, msg: msg
          MARKER_TOKEN = "set-password"
          halt if env.params.url["token"] == MARKER_TOKEN
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "keeps the full level for a constant read from the environment" do
        expect_issue subject, <<-CRYSTAL, msg: msg_high
          API_TOKEN = ENV["API_TOKEN"]
          halt if env.params.url["token"] == API_TOKEN
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "CSRF token checks" do
      it "reports a check of the session token at medium confidence" do
        code = <<-CRYSTAL
          post "/save" do |env|
            halt env, 403 if env.session.string("csrf") != env.params.json["authenticity_token"].as(String)
          end
          CRYSTAL
        expect_no_issues subject, code
        medium.catch(Ameba::Source.new(code, "src/app.cr")).issues.map(&.message).should eq [msg]
      end

      it "finds the name through an assignment" do
        expect_no_issues subject, <<-CRYSTAL
          post "/save" do |env|
            submitted = env.params.body["token"]
            expected = xsrf_token
            halt env, 403 unless submitted == expected
          end
          CRYSTAL
      end

      it "finds the name in the path of the file" do
        code = <<-CRYSTAL
          def call(env)
            submitted = env.params.body["token"]
            halt env, 403 unless submitted == stored_secret
            call_next(env)
          end
          CRYSTAL
        expect_no_issues subject, code, path: "src/handlers/csrf.cr"
        subject.catch(Ameba::Source.new(code, "src/handlers/auth.cr")).issues.size.should eq 1
      end

      it "takes the names from the configuration" do
        code = <<-CRYSTAL
          post "/save" do |env|
            halt env, 403 unless env.params.body["token"] == form_guard_secret
          end
          CRYSTAL
        expect_no_issues TimingUnsafeComparison.from_yaml("CsrfNames: [form_guard]"), code
        subject.catch(Ameba::Source.new(code, "src/app.cr")).issues.size.should eq 1
      end
    end

    describe "bcrypt password objects" do
      reported = ->(level : String, code : String, files : Hash(String, String)) do
        source = Ameba::Source.new(code, "src/login.cr")
        with_project(TimingUnsafeComparison.from_yaml("MinConfidence: #{level}"), files).test(source)
        source.issues.map(&.message)
      end
      no_files = Hash(String, String).new

      it "allows a new object on the left side" do
        reported.call("Low", "Crypto::Bcrypt::Password.new(user.password_hash) == params[\"password\"]", no_files).should be_empty
        reported.call("Low", "Crypto::Bcrypt::Password.create(secret) != params[\"password\"]", no_files).should be_empty
      end

      it "allows a local that only holds such objects" do
        reported.call("Low", <<-CRYSTAL, no_files).should be_empty
          password_hash = Crypto::Bcrypt::Password.new(user.password_hash)
          password_hash = Crypto::Bcrypt::Password.create(secret) if password_hash.cost < 11
          password_hash == params["password"]
          CRYSTAL
      end

      it "flags a local or a parameter with another value" do
        reported.call("High", <<-CRYSTAL, no_files).should eq [msg_high]
          password_hash = user.password_hash
          password_hash = Crypto::Bcrypt::Password.new(password_hash) if hashed
          password_hash == params["password"]
          CRYSTAL
        reported.call("High", <<-CRYSTAL, no_files).should eq [msg_high]
          def check(password_hash)
            password_hash = Crypto::Bcrypt::Password.new(password_hash) if hashed
            password_hash == params["password"]
          end
          CRYSTAL
        reported.call("High", <<-CRYSTAL, no_files).should eq [msg_high]
          password_hash = Crypto::Bcrypt::Password.new(user.password_hash)
          users.each do |other|
            password_hash == params["password"]
            password_hash = other.password_hash
          end
          CRYSTAL
        reported.call("High", <<-CRYSTAL, no_files).should eq [msg_high]
          password_hash = Crypto::Bcrypt::Password.new(user.password_hash)
          password_hash, name = user.password_hash, user.name
          password_hash == params["password"]
          CRYSTAL
        reported.call("High", <<-CRYSTAL, no_files).should eq [msg_high]
          password_hash = Crypto::Bcrypt::Password.new(user.password_hash)
          name, *password_hash = user.fields
          password_hash == params["password"]
          CRYSTAL
      end

      it "flags the text of such an object" do
        ["to_s", "digest", "salt"].each do |name|
          reported.call("High", "password_hash = Crypto::Bcrypt::Password.new(hash)\npassword_hash.#{name} == params[\"password\"]", no_files).should eq [msg_high]
        end
      end

      it "keeps the level when only the right side is such an object" do
        reported.call("High", "params[\"password\"] == Crypto::Bcrypt::Password.new(user.password_hash)", no_files).should eq [msg_high]
      end

      it "allows the result of a project method that returns such an object" do
        [
          "def self.stored(hash) : Crypto::Bcrypt::Password\n  load(hash)\nend",
          "def self.stored(hash) : Crypto::Bcrypt::Password?\n  load(hash)\nend",
          "def self.stored(hash)\n  Crypto::Bcrypt::Password.new(hash)\nend",
          "def self.stored(hash)\n  hash = hash.strip\n  Crypto::Bcrypt::Password.new(hash)\nend",
        ].each do |method|
          reported.call("Low", "Vault.stored(hash) == params[\"password\"]", {"src/vault.cr" => "class Vault\n#{method}\nend"}).should be_empty
        end
      end

      it "flags the result of a project method that may return text" do
        [
          "def self.stored(hash)\n  hash\nend",
          "def self.stored(hash) : String\n  hash\nend",
          "def self.stored(hash) : Crypto::Bcrypt::Password | String\n  Crypto::Bcrypt::Password.new(hash)\nend",
          "def self.stored(hash)\n  return hash if plain?(hash)\n  Crypto::Bcrypt::Password.new(hash)\nend",
          "def self.stored(hash)\n  plain?(hash) ? hash : Crypto::Bcrypt::Password.new(hash)\nend",
          "def self.stored(hash)\n  {% if flag?(:plain) %} return hash {% end %}\n  Crypto::Bcrypt::Password.new(hash)\nend",
          "def self.stored(hash)\n  Crypto::Bcrypt::Password.new(hash)\nend\ndef self.stored(hash : Nil)\n  \"\"\nend",
        ].each do |method|
          reported.call("High", "Vault.stored(hash) == params[\"password\"]", {"src/vault.cr" => "class Vault\n#{method}\nend"}).should eq [msg_high]
        end
      end

      it "flags the result when any other method with the name may return text" do
        text = "def self.stored(hash)\n  hash\nend"
        vault = "class Vault\n  def self.stored(hash : Bytes)\n    Crypto::Bcrypt::Password.new(String.new(hash))\n  end\nend"
        {
          "class Store\n#{text}\nend\nclass Vault < Store\nend",
          "class Store\n#{text}\nend\nclass Vault < Store\nend\nalias Vault = Store",
          "enum Vault\n  Open\n#{text}\nend",
          "module Vault\n  def stored(hash : String)\n    hash\n  end\nend",
          "module Texts\n  def stored(hash, cost)\n    hash\n  end\nend",
          "abstract class Store\n  abstract def stored(hash)\nend",
          "class Store\n  text_reader stored\nend",
        }.each do |other|
          [vault, vault.sub("class Vault", "class Admin::Vault")].each do |type|
            reported.call("High", "Vault.stored(hash) == params[\"password\"]", {"src/vault.cr" => type, "src/store.cr" => other}).should eq [msg_high]
          end
        end
        reported.call("Low", "Vault.stored(hash) == params[\"password\"]", {"src/vault.cr" => vault, "src/store.cr" => vault.sub("Vault", "Store")}).should be_empty
      end

      it "allows a method that the type itself or the top level defines" do
        method = "def stored_password : Crypto::Bcrypt::Password\n  load\nend\n"
        ["", "self."].each do |receiver|
          check = "def check(env)\n  #{receiver}stored_password == env.params.query[\"password\"]\nend\n"
          reported.call("Low", "class Vault\n#{method}#{check}end", no_files).should be_empty
          reported.call("Low", "class Vault\n#{check}end", {"src/vault.cr" => "class Vault\n#{method}end"}).should be_empty
          reported.call("Low", "class Show\n#{check}end", {"src/vault.cr" => method}).should be_empty
        end
      end

      it "flags such a method of another type" do
        method = "def stored_password : Crypto::Bcrypt::Password\n  load\nend\n"
        check = "def check(env)\n  stored_password == env.params.query[\"password\"]\nend\n"
        reported.call("High", "class Show < Page\n#{check}end", {"src/vault.cr" => "class Vault\n#{method}end"}).should eq [msg_high]
        reported.call("High", "class Vault\n#{method}end\nclass Show < Page\n#{check}end", no_files).should eq [msg_high]
      end

      it "flags a member or a method of an object, because its type is not known" do
        [
          "property password_hash : Crypto::Bcrypt::Password",
          "def password_hash : Crypto::Bcrypt::Password\n  load\nend",
          "def password_hash\n  Crypto::Bcrypt::Password.new(hash)\nend",
        ].each do |member|
          files = {"src/user.cr" => "class User\n#{member}\nend"}
          ["user", "env.session", "User.find(1)"].each do |receiver|
            reported.call("High", "#{receiver}.password_hash == params[\"password\"]", files).should eq [msg_high]
          end
        end
      end
    end
  end
end
