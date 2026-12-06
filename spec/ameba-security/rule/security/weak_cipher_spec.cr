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

      it "flags RC4 and the other ciphers with 64-bit blocks" do
        %w[rc4 rc2-cbc rc5-cbc idea-cbc bf-cbc blowfish cast5-cbc].each do |name|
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

      it "flags the OpenSSL aliases written as one part" do
        %w[bf des des3 desx cast5].each do |name|
          expect_issue subject, <<-CRYSTAL, msg: "`#{name}` is a weak cipher; use `aes-256-gcm`"
            cipher = OpenSSL::Cipher.new("#{name}")
                   # #{"^" * (name.size + 23)} error: %{msg}
            CRYSTAL
        end
      end

      it "flags a name given as a named argument" do
        expect_issue subject, <<-CRYSTAL, msg: "`des-cbc` is a weak cipher; use `aes-256-gcm`"
          cipher = OpenSSL::Cipher.new(name: "des-cbc")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a weak name in one branch of a ternary" do
        expect_issue subject, <<-CRYSTAL, msg: "`aes-128-ecb` is a weak cipher; use `aes-256-gcm`"
          cipher = OpenSSL::Cipher.new(legacy ? "aes-128-ecb" : "aes-256-gcm")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a constructor reached through an alias" do
        expect_issue subject, <<-CRYSTAL, msg: "`rc2-cbc` is a weak cipher; use `aes-256-gcm`"
          alias Ciphers = OpenSSL::Cipher
          cipher = Ciphers.new("rc2-cbc")
                 # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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

      it "compares whole parts of the name" do
        expect_no_issues subject, <<-CRYSTAL
          a = OpenSSL::Cipher.new("desert")
          b = OpenSSL::Cipher.new("castle")
          c = OpenSSL::Cipher.new("bfx-cbc")
          d = OpenSSL::Cipher.new("rc40")
          CRYSTAL
      end

      it "does not flag a ternary with strong names" do
        expect_no_issues subject, <<-CRYSTAL
          cipher = OpenSSL::Cipher.new(legacy ? "aes-128-cbc" : "aes-256-gcm")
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
