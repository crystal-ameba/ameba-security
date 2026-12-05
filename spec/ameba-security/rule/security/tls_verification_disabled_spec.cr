require "../../../spec_helper"

module Ameba::Rule::Security
  describe TlsVerificationDisabled do
    high = TlsVerificationDisabled::MSG_UNCONDITIONAL
    soft = TlsVerificationDisabled::MSG_CONDITIONAL
    subject = TlsVerificationDisabled.new
    medium = TlsVerificationDisabled.from_yaml("MinConfidence: Medium")
    low = TlsVerificationDisabled.from_yaml("MinConfidence: Low")

    describe "unconditional shapes" do
      it "flags an assignment of VerifyMode::NONE" do
        expect_issue subject, <<-CRYSTAL, msg: high
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an assignment on a nested receiver" do
        expect_issue subject, <<-CRYSTAL, msg: high
            client.tls.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a named argument" do
        expect_issue subject, <<-CRYSTAL, msg: high
          x = Connection.new(host, verify_mode: OpenSSL::SSL::VerifyMode::NONE)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the insecure client context" do
        expect_issue subject, <<-CRYSTAL, msg: high
          x = HTTP::Client.new(host, tls: OpenSSL::SSL::Context::Client.insecure)
                                        # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an unconditional assignment inside a method" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def connect(context)
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags an assignment inside a block" do
        expect_issue subject, <<-CRYSTAL, msg: high
          clients.each do |client|
            client.tls.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "opt-in helpers" do
      it "reports an unconditional site in an insecure helper at medium" do
        code = <<-CRYSTAL
          def insecure_context
            context = OpenSSL::SSL::Context::Client.new
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
            context
          end
          CRYSTAL
        expect_no_issues subject, code
        expect_issue medium, <<-CRYSTAL, msg: soft
          def insecure_context
            context = OpenSSL::SSL::Context::Client.new
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            context
          end
          CRYSTAL
      end
    end

    describe "conditional shapes" do
      it "hides conditional sites by default" do
        expect_no_issues subject, <<-CRYSTAL
          if options.insecure?
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          end
          CRYSTAL
      end

      it "flags a site behind an if at medium" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          if options.insecure?
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a site behind an unless at medium" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          unless verify
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a site behind a case at medium" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          case mode
          when "off"
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a modifier condition at medium" do
        expect_issue medium, <<-CRYSTAL, msg: soft
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE if skip_verify
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a site behind a boolean operator at medium" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          skip_verify && context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
                       # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a conditional insecure context at medium" do
        expect_issue medium, <<-CRYSTAL, msg: soft
              tls = OpenSSL::SSL::Context::Client.insecure if insecure
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports a test environment condition only at low" do
        code = <<-CRYSTAL
          if ENV["APP_ENV"] == "test"
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          end
          CRYSTAL
        expect_no_issues medium, code
        expect_issue low, <<-CRYSTAL, msg: soft
          if ENV["APP_ENV"] == "test"
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports a site whose other arm verifies only at low" do
        code = <<-CRYSTAL
          if insecure
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          else
            context.verify_mode = OpenSSL::SSL::VerifyMode::PEER
          end
          CRYSTAL
        expect_no_issues medium, code
        expect_issue low, <<-CRYSTAL, msg: soft
          if insecure
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          else
            context.verify_mode = OpenSSL::SSL::VerifyMode::PEER
          end
          CRYSTAL
      end
    end

    describe "server contexts" do
      it "allows a receiver built from a server context" do
        expect_no_issues low, <<-CRYSTAL
          context = OpenSSL::SSL::Context::Server.new
          context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          CRYSTAL
      end

      it "allows a method that returns a server context" do
        expect_no_issues low, <<-CRYSTAL
          def build(config) : OpenSSL::SSL::Context::Server
            context = config.context
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
            context
          end
          CRYSTAL
      end

      it "still flags a client context" do
        expect_issue subject, <<-CRYSTAL, msg: high
            context = OpenSSL::SSL::Context::Client.new
            context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "safe code" do
      it "allows verifying modes" do
        expect_no_issues low, <<-CRYSTAL
          context.verify_mode = OpenSSL::SSL::VerifyMode::PEER
          x = Connection.new(host, verify_mode: OpenSSL::SSL::VerifyMode::PEER)
          CRYSTAL
      end

      it "allows a client context with a CA file" do
        expect_no_issues low, <<-CRYSTAL
          context = OpenSSL::SSL::Context::Client.new
          context.ca_certificates = "ca.pem"
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/client_spec.cr"
          context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro disable(context)
            {{context}}.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          end
          CRYSTAL
      end
    end
  end
end
