require "../../../spec_helper"

module Ameba::Rule::Security
  describe SecretEnvFallback do
    msg = SecretEnvFallback::MSG
    subject = SecretEnvFallback.new
    medium = SecretEnvFallback.from_yaml("MinConfidence: Medium")
    low = SecretEnvFallback.from_yaml("MinConfidence: Low")
    names = SecretEnvFallback.from_yaml("SecretNames: [session]")
    allowed = SecretEnvFallback.from_yaml("AllowedLiterals: [dev-only-secret]")

    describe "optional read with a fallback" do
      it "flags a literal fallback" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          SECRET = ENV["SESSION_SECRET"]? || "change-me-please"
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the fallback in an assignment" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          password = ENV["SITE_SECRET"]? || "postgres"
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the fallback in a named argument" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          connect(password: ENV["SITE_SECRET"]? || "postgres")
                          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the fallback after an or-assign" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          @token ||= ENV["API_TOKEN"]? || "token-value"
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the fallback inside an interpolation" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          url = "postgres://app:#{ENV["POSTGRES_SECRET_X"]? || "password"}@host/db"
                                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a required read" do
        expect_no_issues subject, <<-CRYSTAL
          SECRET = ENV["SESSION_SECRET"]
          CRYSTAL
      end

      it "allows a failing fallback" do
        expect_no_issues subject, <<-CRYSTAL
          SECRET = ENV["SESSION_SECRET"]? || raise "SESSION_SECRET is not set"
          CRYSTAL
      end

      it "allows a fallback that is not a string literal" do
        expect_no_issues subject, <<-CRYSTAL
          secret = ENV["SESSION_SECRET"]? || generate_secret
          other = ENV["SESSION_SECRET"]? || 12345678
          CRYSTAL
      end
    end

    describe "fetch" do
      it "flags a literal default" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          key = ENV.fetch("A_TOKEN", "default-key")
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a literal block" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          key = ENV.fetch("A_TOKEN") { "default-key" }
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a block that raises" do
        expect_no_issues subject, <<-CRYSTAL
          key = ENV.fetch("A_TOKEN") { raise "A_TOKEN is not set" }
          CRYSTAL
      end

      it "allows a fetch without a default" do
        expect_no_issues subject, <<-CRYSTAL
          key = ENV.fetch("A_TOKEN")
          CRYSTAL
      end

      it "ignores fetch on other receivers" do
        expect_no_issues subject, <<-CRYSTAL
          key = options.fetch("A_TOKEN", "default-key")
          CRYSTAL
      end

      it "ignores a receiver that only ends in ENV" do
        expect_no_issues subject, <<-CRYSTAL
          key = Other::ENV.fetch("A_TOKEN", "default-key")
          CRYSTAL
      end

      it "follows an alias of ENV defined in the file" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Settings = ENV
          key = Settings.fetch("A_TOKEN", "default-key")
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "value kept in a variable" do
      it "flags a fallback applied to a local" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          value = ENV["API_TOKEN"]?
          key = value || "default-token"
              # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an or-assign on a local" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          value = ENV["API_TOKEN"]?
          key = value ||= "default-token"
              # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a fallback applied to an instance variable read in the same method" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def setup
            @value = ENV["API_TOKEN"]?
            key = @value ||= "default-token"
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "stops at variables that refer to each other" do
        expect_no_issues subject, <<-CRYSTAL
          first = nil
          second = first
          first = second
          key = first || "default-token"
          first ||= "default-token"
          CRYSTAL
      end

      it "allows a local that holds something else" do
        expect_no_issues subject, <<-CRYSTAL
          value = options["API_TOKEN"]?
          key = value || "default-token"
          CRYSTAL
      end

      it "allows a local read from a variable that is not a secret" do
        expect_no_issues subject, <<-CRYSTAL
          value = ENV["APP_NAME"]?
          key = value || "default-name"
          CRYSTAL
      end
    end

    describe "fallback forms" do
      it "flags a constant that holds a literal" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          DEFAULT_TOKEN = "default-token"
          key = ENV.fetch("API_TOKEN", DEFAULT_TOKEN)
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a constant used with an optional read" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          DEFAULT_TOKEN = "default-token"
          key = ENV["API_TOKEN"]? || DEFAULT_TOKEN
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a fallback built from literals" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          key = ENV["API_TOKEN"]? || "default" + "-token"
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an interpolation of literals" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          key = ENV["API_TOKEN"]? || "default-#{"token"}"
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an interpolation of constants" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          key = ENV["API_TOKEN"]? || "default-#{1 + 1}-token"
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a constant that holds a call" do
        expect_no_issues subject, <<-CRYSTAL
          DEFAULT_TOKEN = Random::Secure.hex
          key = ENV.fetch("API_TOKEN", DEFAULT_TOKEN)
          CRYSTAL
      end

      it "allows an interpolation of a variable" do
        expect_no_issues subject, <<-'CRYSTAL'
          key = ENV["API_TOKEN"]? || "default-#{name}"
          CRYSTAL
      end
    end

    describe "secret names" do
      it "flags names by their words" do
        %w[JWT_SECRET DB_PASSWORD DB_PASSWD DB_PASS STRIPE_API_KEY SIGNING_PRIVATE_KEY PASSWORD_SALT SECRET_KEY_BASE GITHUB_TOKEN TOKEN ENCRYPTION_KEY api_key dbPassword DbPassword].each do |name|
          source = %(x = ENV.fetch("#{name}", "fallback-value"))
          rule = SecretEnvFallback.from_yaml("MinConfidence: Medium")
          s = Ameba::Source.new(source, "src/a.cr")
          rule.catch(s).should_not be_valid
        end
      end

      it "ignores names that only look similar" do
        %w[TOKEN_TTL SECRET_MAX KEY_LIMIT KEY_PREFIX TOKEN_FORMAT SECRET_URL KEY_PATH SECRET_FILE KEY_NAME TOKEN_HEADER ACCESS_TOKENS TOKENIZER PASSENGER_COUNT DESERT PUBLIC_VALUE].each do |name|
          source = %(x = ENV.fetch("#{name}", "fallback-value"))
          rule = SecretEnvFallback.new
          s = Ameba::Source.new(source, "src/a.cr")
          rule.catch(s).should be_valid
        end
      end

      it "uses the configured words" do
        expect_issue names, <<-CRYSTAL, msg: msg
          x = ENV.fetch("SESSION_COOKIE", "fallback-value")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_no_issues names, <<-CRYSTAL
          x = ENV.fetch("JWT_SECRET", "fallback-value")
          CRYSTAL
      end

      it "allows a name ending in email, issuer or audience" do
        expect_no_issues subject, <<-CRYSTAL
          a = ENV.fetch("PASSWORD_RESET_EMAIL", "support@example.org")
          b = ENV["TOKEN_ISSUER"]? || "https://example.org"
          c = ENV["TOKEN_AUDIENCE"]? || "accounts"
          CRYSTAL
      end

      it "flags a secret of an email address, an issuer or an audience" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          a = ENV.fetch("EMAIL_SECRET", "fallback-value")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          b = ENV["AUDIENCE_TOKEN"]? || "fallback-value"
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          c = ENV["ISSUER_PRIVATE_KEY"]? || "fallback-value"
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "uses the configured words that mark a name as not secret" do
        rule = SecretEnvFallback.from_yaml("NotSecretNames: [handle]")
        expect_no_issues rule, <<-CRYSTAL
          x = ENV.fetch("API_KEY_HANDLE", "fallback-value")
          CRYSTAL
        expect_issue rule, <<-CRYSTAL, msg: msg
          x = ENV.fetch("API_KEY_PATH", "fallback-value")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "ignores names that are not literals" do
        expect_no_issues subject, <<-CRYSTAL
          x = ENV.fetch(name, "fallback-value")
          y = ENV[name]? || "fallback-value"
          CRYSTAL
      end
    end

    describe "the word key" do
      it "does not read a plain key as a secret" do
        expect_no_issues low, <<-CRYSTAL
          a = ENV["SESSION_KEY"]? || "_app_session"
          b = ENV.fetch("CACHE_KEY", "pages-v2")
          CRYSTAL
      end

      it "reads a named kind of key as a secret" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          a = ENV["SIGNING_KEY"]? || "change-me-please"
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reads a plain key as a secret when the project lists the word" do
        rule = SecretEnvFallback.from_yaml("SecretNames: [key]")
        expect_issue rule, <<-CRYSTAL, msg: msg
          a = ENV["SESSION_KEY"]? || "change-me-please"
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "credentials for another service" do
      it "hides a password, an API key, an access key and a client secret by default" do
        expect_no_issues subject, <<-CRYSTAL
          a = ENV["DB_PASSWORD"]? || "postgres"
          b = ENV.fetch("STRIPE_API_KEY", "sk_test")
          c = ENV.fetch("AWS_SECRET_ACCESS_KEY") { "local" }
          d = ENV["GOOGLE_CLIENT_SECRET"]? || "YOUR_SECRET"
          CRYSTAL
      end

      it "reports them at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          a = ENV["DB_PASSWORD"]? || "postgres"
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          password = ENV["SMTP_PASS"]?
          password ||= "mailer"
          # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "keeps a name that only starts with one of the words" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          a = ENV["PASSWORD_PEPPER_SECRET"]? || "change-me"
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "uses the configured names" do
        rule = SecretEnvFallback.from_yaml("ServiceCredentialNames: [token]")
        expect_no_issues rule, <<-CRYSTAL
          a = ENV["GITHUB_TOKEN"]? || "none-given"
          CRYSTAL
        expect_issue rule, <<-CRYSTAL, msg: msg
          a = ENV["DB_PASSWORD"]? || "postgres"
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not read a time setting of a secret as a secret" do
        expect_no_issues low, <<-CRYSTAL
          a = ENV["SECRET_CHECK_INTERVAL"]? || "24h"
          b = ENV.fetch("TOKEN_TIMEOUT", "30s")
          c = ENV.fetch("TOKEN_EXPIRY", "1d")
          CRYSTAL
      end
    end

    describe "settings that the production file replaces" do
      reported = ->(level : String, path : String, files : Hash(String, String)) do
        source = Ameba::Source.new(%(config.secret_key = ENV["APP_SECRET_KEY"]? || "dev-only"), path)
        with_project(SecretEnvFallback.from_yaml("MinConfidence: #{level}"), files).test(source)
        source.issues.size
      end
      production = {"config/settings/production.cr" => %(config.secret_key = ENV.fetch("APP_SECRET_KEY"))}

      it "reports the fallback at medium confidence when the production file reads the variable" do
        reported.call("High", "config/settings/base.cr", production).should eq 0
        reported.call("Medium", "config/settings/base.cr", production).should eq 1
      end

      it "keeps the full level without such a file, in another folder or for another variable" do
        reported.call("High", "config/settings/base.cr", Hash(String, String).new).should eq 1
        reported.call("High", "config/base.cr", production).should eq 1
        reported.call("High", "config/settings/base.cr", {"config/settings/production.cr" => %(x = ENV.fetch("OTHER_SECRET"))}).should eq 1
      end

      it "keeps the full level in the production file itself" do
        files = {"config/settings/production.cr" => %(config.secret_key = ENV["APP_SECRET_KEY"]? || "dev-only")}
        reported.call("High", "config/settings/production.cr", files).should eq 1
      end

      it "uses the configured file names" do
        source = Ameba::Source.new(%(config.secret_key = ENV["APP_SECRET_KEY"]? || "dev-only"), "config/settings/base.cr")
        files = {"config/settings/live.cr" => %(config.secret_key = ENV.fetch("APP_SECRET_KEY"))}
        with_project(SecretEnvFallback.from_yaml("ProductionFileNames: [live]"), files).test(source)
        source.issues.should be_empty
      end
    end

    describe "fallback literals" do
      it "allows empty literals" do
        expect_no_issues subject, <<-CRYSTAL
          a = ENV.fetch("A_TOKEN", "")
          b = ENV["A_TOKEN"]? || ""
          CRYSTAL
      end

      it "reports short literals" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          a = ENV.fetch("A_TOKEN", "abc")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          b = ENV["SESSION_SECRET"]? || "x"
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows numeric literals" do
        expect_no_issues subject, <<-CRYSTAL
          a = ENV.fetch("A_TOKEN", "12345")
          CRYSTAL
      end

      it "allows a fallback that is a switch" do
        expect_no_issues low, <<-CRYSTAL
          a = ENV.fetch("PASSWORD_LOGIN_ENABLED", "true") == "true"
          b = ENV["REQUIRE_TOKEN"]? || "false"
          c = ENV.fetch("PASSWORD") { "true" }
          d = ENV.fetch("PASSWORD_LOGIN", "yes")
          e = ENV["REQUIRE_TOKEN"]? || "no"
          f = ENV.fetch("TOKEN_AUTH", "on")
          g = ENV["TOKEN_AUTH"]? || "off"
          CRYSTAL
      end

      it "allows configured literals" do
        expect_no_issues allowed, <<-CRYSTAL
          a = ENV.fetch("A_TOKEN", "dev-only-secret")
          CRYSTAL
        expect_issue allowed, <<-CRYSTAL, msg: msg
          a = ENV.fetch("A_TOKEN", "other-secret")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "medium confidence" do
      it "flags a chain that ends in a literal" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          secret = ENV["SESSION_SECRET"]? || read_file || "fallback-value"
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a parenthesised fallback that ends in a literal" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          secret = ENV["SESSION_SECRET"]? || (read_file || "fallback-value")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a conditional fallback with a literal branch" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          secret = ENV["SESSION_SECRET"]? || (strict ? abort("missing") : "fallback-value")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "hides the chain by default" do
        expect_no_issues subject, <<-CRYSTAL
          secret = ENV["SESSION_SECRET"]? || read_file || "fallback-value"
          CRYSTAL
      end

      it "shows the direct literal fallback by default" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          secret = ENV["SESSION_SECRET"]? || "fallback-value"
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "conditions on the environment" do
      it "lowers a fallback in a branch of an environment predicate" do
        code = <<-CRYSTAL
          if development?
            secret = ENV["SESSION_SECRET"]? || "fallback-value"
          end
          CRYSTAL
        expect_no_issues subject, code
        expect_issue medium, <<-CRYSTAL, msg: msg
          if development?
            secret = ENV["SESSION_SECRET"]? || "fallback-value"
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers a fallback in both arms of the same condition" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          if Env.production?
            secret = ENV["SESSION_SECRET"]? || "first-value"
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          else
            secret = ENV["SESSION_SECRET"]? || "second-value"
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers a fallback in a ternary of a predicate" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          secret = test? ? ENV.fetch("SESSION_SECRET", "fallback-value") : ENV["SESSION_SECRET"]
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "lowers a fallback after unless" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          unless production?
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers a fallback in a block inside a branch" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          if development?
            configure do |config|
              config.secret = ENV.fetch("SESSION_SECRET", "fallback-value")
                            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "lowers a fallback in a nested conditional of a predicate" do
        expect_issue low, <<-CRYSTAL, msg: msg
          secret = ENV["SESSION_SECRET"]? || (production? ? abort("missing") : "fallback-value")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_no_issues medium, <<-CRYSTAL
          secret = ENV["SESSION_SECRET"]? || (production? ? abort("missing") : "fallback-value")
          CRYSTAL
      end

      it "lowers a fallback under a comparison of an environment variable" do
        expect_no_issues subject, <<-CRYSTAL
          if ENV["APP_ENV"]? == "development"
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
          end
          CRYSTAL
        expect_issue medium, <<-CRYSTAL, msg: msg
          if ENV["APP_ENV"]? == "development"
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not guess what the compared word means" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          if ENV["APP_ENV"]? == "production"
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers a fallback in a case on an environment variable" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          case ENV["APP_ENV"]?
          when "development"
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a fallback under an unrelated condition at the full level" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          if enabled?
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a fallback under a check that the variable exists" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          if ENV["SESSION_SECRET"]?
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "uses the configured predicates" do
        rule = SecretEnvFallback.from_yaml("EnvironmentPredicates: [staging?]\nMinConfidence: Medium")
        expect_issue rule, <<-CRYSTAL, msg: msg
          if staging?
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
        expect_issue SecretEnvFallback.new, <<-CRYSTAL, msg: msg
          if staging?
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "environment files" do
      code = %(x = ENV.fetch("A_TOKEN", "default-key"))

      it "skips files named after a development or test environment" do
        %w[config/environments/development.cr config/test.yml.ecr src/config/dev.cr src/config/Testing.cr].each do |path|
          rule = SecretEnvFallback.new
          rule.catch(Ameba::Source.new(code, path)).should be_valid
        end
      end

      it "uses the configured file names" do
        rule = SecretEnvFallback.from_yaml("NonProductionFileNames: [local]")
        rule.catch(Ameba::Source.new(code, "src/config/local.cr")).should be_valid
        rule.catch(Ameba::Source.new(code, "src/config/dev.cr")).should_not be_valid
      end

      it "flags other files" do
        expect_issue subject, <<-CRYSTAL, path: "config/environments/production.cr", msg: msg
          x = ENV.fetch("A_TOKEN", "default-key")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_issue subject, <<-CRYSTAL, path: "src/config/devices.cr", msg: msg
          x = ENV.fetch("A_TOKEN", "default-key")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a fallback at medium confidence in other files" do
        expect_issue medium, <<-CRYSTAL, path: "src/config/test_helper.cr", msg: msg
          x = ENV["A_TOKEN"]? || read_file || "default-key"
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "skipped code" do
      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/thing_spec.cr"
          x = ENV.fetch("A_TOKEN", "default-key")
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro run
            ENV.fetch("A_TOKEN", "default-key")
          end
          CRYSTAL
      end
    end
  end
end
