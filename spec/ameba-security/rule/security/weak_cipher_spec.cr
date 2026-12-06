require "../../../spec_helper"

module Ameba::Rule::Security
  describe WeakCipher do
    subject = WeakCipher.new

    describe "weak names" do
      it "flags an ECB mode name" do
        expect_issue subject, <<-CRYSTAL, msg: "`aes-128-ecb` is a weak cipher; use `aes-256-gcm`"
          cipher = OpenSSL::Cipher.new("aes-128-ecb")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a DES name" do
        expect_issue subject, <<-CRYSTAL, msg: "`des-ede3-cbc` is a weak cipher; use `aes-256-gcm`"
          cipher = OpenSSL::Cipher.new("des-ede3-cbc")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags RC4, RC2, Blowfish and CAST names" do
        %w[rc4 rc2-cbc bf-cbc blowfish cast5-cbc].each do |name|
          expect_issue subject, <<-CRYSTAL, msg: "`#{name}` is a weak cipher; use `aes-256-gcm`"
            cipher = OpenSSL::Cipher.new("#{name}")
                   # #{"^" * (name.size + 23)} error: %{msg}
            CRYSTAL
        end
      end

      it "ignores the case of the name" do
        expect_issue subject, <<-CRYSTAL, msg: "`AES-256-ECB` is a weak cipher; use `aes-256-gcm`"
          cipher = OpenSSL::Cipher.new("AES-256-ECB")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a name held by a constant of the same file" do
        expect_issue subject, <<-CRYSTAL, msg: "`bf-ecb` is a weak cipher; use `aes-256-gcm`"
          ALGORITHM = "bf-ecb"
          cipher = OpenSSL::Cipher.new(ALGORITHM)
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a fully qualified constructor" do
        expect_issue subject, <<-CRYSTAL, msg: "`rc4` is a weak cipher; use `aes-256-gcm`"
          cipher = ::OpenSSL::Cipher.new("rc4")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "safe code" do
      it "does not flag strong ciphers" do
        expect_no_issues subject, <<-CRYSTAL
          a = OpenSSL::Cipher.new("aes-256-gcm")
          b = OpenSSL::Cipher.new("aes-256-cbc")
          CRYSTAL
      end

      it "does not analyse names from variables or interpolation" do
        expect_no_issues subject, <<-'CRYSTAL'
          a = OpenSSL::Cipher.new(name)
          b = OpenSSL::Cipher.new("aes-#{bits}-ecb")
          c = OpenSSL::Cipher.new(Settings::ALGORITHM)
          CRYSTAL
      end

      it "does not flag other classes" do
        expect_no_issues subject, <<-CRYSTAL
          a = Other::Cipher.new("aes-128-ecb")
          b = OpenSSL::Cipher.build("aes-128-ecb")
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/cipher_spec.cr"
          cipher = OpenSSL::Cipher.new("aes-128-ecb")
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro build
            OpenSSL::Cipher.new("aes-128-ecb")
          end
          CRYSTAL
      end
    end

    describe "configuration" do
      it "flags names from ExtraWeakCiphers" do
        rule = WeakCipher.from_yaml("ExtraWeakCiphers: [aes-128-cbc]")
        expect_issue rule, <<-CRYSTAL, msg: "`AES-128-CBC` is a weak cipher; use `aes-256-gcm`"
          cipher = OpenSSL::Cipher.new("AES-128-CBC")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "never flags names from AllowedCiphers" do
        rule = WeakCipher.from_yaml("AllowedCiphers: [DES-EDE3-CBC]")
        expect_no_issues rule, <<-CRYSTAL
          cipher = OpenSSL::Cipher.new("des-ede3-cbc")
          CRYSTAL
      end

      it "keeps reporting at a lower minimum confidence" do
        rule = WeakCipher.from_yaml("MinConfidence: Low")
        expect_issue rule, <<-CRYSTAL, msg: "`rc4` is a weak cipher; use `aes-256-gcm`"
          cipher = OpenSSL::Cipher.new("rc4")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end
  end
end
