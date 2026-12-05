require "../../../spec_helper"

module Ameba::Rule::Security
  describe SecretEnvFallback do
    msg = SecretEnvFallback::MSG
    subject = SecretEnvFallback.new
    medium = SecretEnvFallback.from_yaml("MinConfidence: Medium")
    names = SecretEnvFallback.from_yaml("SecretNames: SESSION")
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
          password = ENV["DB_PASSWORD"]? || "postgres"
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the fallback in a named argument" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          connect(password: ENV["DB_PASSWORD"]? || "postgres")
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
          url = "postgres://app:#{ENV["POSTGRES_PASSWORD"]? || "password"}@host/db"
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
          key = ENV.fetch("API_KEY", "default-key")
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a literal block" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          key = ENV.fetch("API_KEY") { "default-key" }
              # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a block that raises" do
        expect_no_issues subject, <<-CRYSTAL
          key = ENV.fetch("API_KEY") { raise "API_KEY is not set" }
          CRYSTAL
      end

      it "allows a fetch without a default" do
        expect_no_issues subject, <<-CRYSTAL
          key = ENV.fetch("API_KEY")
          CRYSTAL
      end

      it "ignores fetch on other receivers" do
        expect_no_issues subject, <<-CRYSTAL
          key = options.fetch("API_KEY", "default-key")
          CRYSTAL
      end
    end

    describe "secret names" do
      it "flags each default name shape" do
        %w[JWT_SECRET DB_PASSWORD DB_PASSWD STRIPE_API_KEY SIGNING_PRIVATE_KEY PASSWORD_SALT SECRET_KEY_BASE GITHUB_TOKEN ENCRYPTION_KEY].each do |name|
          source = %(x = ENV.fetch("#{name}", "fallback-value"))
          rule = SecretEnvFallback.new
          s = Ameba::Source.new(source, "src/a.cr")
          rule.catch(s).should_not be_valid
        end
      end

      it "ignores names that only look similar" do
        %w[TOKEN_TTL SECRET_MAX KEY_LIMIT KEY_PREFIX TOKEN_FORMAT SECRET_URL KEY_PATH SECRET_FILE KEY_NAME TOKEN_HEADER ACCESS_TOKENS PUBLIC_VALUE].each do |name|
          source = %(x = ENV.fetch("#{name}", "fallback-value"))
          rule = SecretEnvFallback.new
          s = Ameba::Source.new(source, "src/a.cr")
          rule.catch(s).should be_valid
        end
      end

      it "uses the configured pattern" do
        expect_issue names, <<-CRYSTAL, msg: msg
          x = ENV.fetch("SESSION_ID", "fallback-value")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_no_issues names, <<-CRYSTAL
          x = ENV.fetch("JWT_SECRET", "fallback-value")
          CRYSTAL
      end

      it "ignores names that are not literals" do
        expect_no_issues subject, <<-CRYSTAL
          x = ENV.fetch(name, "fallback-value")
          y = ENV[name]? || "fallback-value"
          CRYSTAL
      end
    end

    describe "fallback literals" do
      it "allows empty and short literals" do
        expect_no_issues subject, <<-CRYSTAL
          a = ENV.fetch("API_KEY", "")
          b = ENV.fetch("API_KEY", "abc")
          c = ENV["API_KEY"]? || ""
          CRYSTAL
      end

      it "allows numeric literals" do
        expect_no_issues subject, <<-CRYSTAL
          a = ENV.fetch("API_KEY", "12345")
          CRYSTAL
      end

      it "allows configured literals" do
        expect_no_issues allowed, <<-CRYSTAL
          a = ENV.fetch("API_KEY", "dev-only-secret")
          CRYSTAL
        expect_issue allowed, <<-CRYSTAL, msg: msg
          a = ENV.fetch("API_KEY", "other-secret")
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

    describe "environment guards" do
      it "allows a fallback in a development branch" do
        expect_no_issues medium, <<-CRYSTAL
          if development?
            secret = ENV["SESSION_SECRET"]? || "fallback-value"
          end
          CRYSTAL
      end

      it "allows a fallback in a test branch" do
        expect_no_issues medium, <<-CRYSTAL
          secret = test? ? ENV.fetch("SESSION_SECRET", "fallback-value") : ENV["SESSION_SECRET"]
          CRYSTAL
      end

      it "allows a fallback in the else arm of a production check" do
        expect_no_issues medium, <<-CRYSTAL
          if Env.production?
            secret = ENV["SESSION_SECRET"]
          else
            secret = ENV["SESSION_SECRET"]? || "fallback-value"
          end
          CRYSTAL
      end

      it "allows a fallback after unless production" do
        expect_no_issues medium, <<-CRYSTAL
          unless production?
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
          end
          CRYSTAL
      end

      it "allows a fallback after a negated production check" do
        expect_no_issues medium, <<-CRYSTAL
          if !production?
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
          end
          CRYSTAL
      end

      it "allows a fallback in a block inside a guarded branch" do
        expect_no_issues medium, <<-CRYSTAL
          if development?
            configure do |config|
              config.secret = ENV.fetch("SESSION_SECRET", "fallback-value")
            end
          end
          CRYSTAL
      end

      it "allows a fallback in the guarded arm of a nested conditional" do
        expect_no_issues medium, <<-CRYSTAL
          secret = ENV["SESSION_SECRET"]? || (production? ? abort("missing") : "fallback-value")
          CRYSTAL
      end

      it "allows a fallback under a comparison of an environment variable" do
        expect_no_issues medium, <<-CRYSTAL
          if ENV["APP_ENV"]? == "development"
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
          end
          CRYSTAL
      end

      it "allows a fallback in a case on an environment variable" do
        expect_no_issues medium, <<-CRYSTAL
          case ENV["APP_ENV"]?
          when "development"
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
          end
          CRYSTAL
      end

      it "flags a fallback in the production arm" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          if production?
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a fallback under an unrelated condition" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          if enabled?
            secret = ENV.fetch("SESSION_SECRET", "fallback-value")
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "environment files" do
      code = %(x = ENV.fetch("API_KEY", "default-key"))

      it "skips files named after a development or test environment" do
        %w[config/environments/development.cr config/test.yml.ecr src/config/dev.cr src/config/Testing.cr].each do |path|
          rule = SecretEnvFallback.new
          rule.catch(Ameba::Source.new(code, path)).should be_valid
        end
      end

      it "flags other files" do
        expect_issue subject, <<-CRYSTAL, path: "config/environments/production.cr", msg: msg
          x = ENV.fetch("API_KEY", "default-key")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_issue subject, <<-CRYSTAL, path: "src/config/devices.cr", msg: msg
          x = ENV.fetch("API_KEY", "default-key")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a fallback at medium confidence in other files" do
        expect_issue medium, <<-CRYSTAL, path: "src/config/test_helper.cr", msg: msg
          x = ENV["API_KEY"]? || read_file || "default-key"
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "skipped code" do
      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/thing_spec.cr"
          x = ENV.fetch("API_KEY", "default-key")
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro run
            ENV.fetch("API_KEY", "default-key")
          end
          CRYSTAL
      end
    end
  end
end
