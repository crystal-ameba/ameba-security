require "../../../spec_helper"

module Ameba::Rule::Security
  describe SecretFileDefaultPermissions do
    msg = SecretFileDefaultPermissions::MSG
    subject = SecretFileDefaultPermissions.new
    low = SecretFileDefaultPermissions.from_yaml("MinConfidence: Low")
    custom = SecretFileDefaultPermissions.from_yaml("{MinConfidence: Low, SecretNames: [pin]}")

    describe "default level" do
      it "reports nothing by default" do
        expect_no_issues subject, <<-CRYSTAL
          File.write(token_file, token)
          CRYSTAL
      end
    end

    describe "writes without permissions" do
      it "flags a variable with a secret name" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write(token_file, token)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a method with a secret name" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write(app.password_file, value)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an instance variable" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write(@kubeconfig, config)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a literal path" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write("config/server.key", key)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a literal piece of an interpolation" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          File.write("#{dir}/id_rsa", key)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a joined path" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write(File.join(home, "credentials.json"), data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a variable assigned from a secret path" do
        expect_issue low, <<-CRYSTAL, msg: msg
          path = File.join(home, "secret.txt")
          File.write(path, data)
          # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an open for writing" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.open(secret_path, "w") { |file| file.print(data) }
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an open with a mode argument" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.open(secret_path, mode: "a") { |file| file.print(data) }
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag an open for reading" do
        expect_no_issues low, <<-CRYSTAL
          File.open(secret_path) { |file| file.gets }
          File.open(secret_path, "r") { |file| file.gets }
          CRYSTAL
      end

      it "does not flag a path without a secret name" do
        expect_no_issues low, <<-CRYSTAL
          File.write(report_path, data)
          CRYSTAL
      end
    end

    describe "permissions" do
      it "flags a mode that lets the group in" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write(token_file, token, perm: 0o640)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a mode that lets others in" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write(token_file, token, perm: 0o604)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a positional mode that is open" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write(token_file, token, 0o644)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an open mode that is open" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.open(token_file, "w", perm: 0o644) { |file| file.print(token) }
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag an owner-only mode" do
        expect_no_issues low, <<-CRYSTAL
          File.write(token_file, token, perm: 0o600)
          File.write(token_file, token, perm: 0o400)
          File.write(token_file, token, 0o600)
          File.open(token_file, "w", perm: 0o600) { |file| file.print(token) }
          CRYSTAL
      end

      it "does not flag a mode that is not a literal" do
        expect_no_issues low, <<-CRYSTAL
          File.write(token_file, token, perm: mode)
          File.write(token_file, token, perm: SECRET_MODE)
          CRYSTAL
      end
    end

    describe "names that are not secrets" do
      it "does not flag a public key" do
        expect_no_issues low, <<-CRYSTAL
          File.write(public_key_file, key)
          File.write("id_rsa.pub", key)
          CRYSTAL
      end

      it "does not flag a folder name" do
        expect_no_issues low, <<-CRYSTAL
          File.write(File.join(token_dir, "list.txt"), data)
          CRYSTAL
      end

      it "does not flag a longer extension" do
        expect_no_issues low, <<-CRYSTAL
          File.write("functions/hid.keyboard/protocol", "1")
          File.write("backup.keys", data)
          CRYSTAL
      end

      it "does not flag a cache" do
        expect_no_issues low, <<-CRYSTAL
          File.write(token_cache_path, data)
          CRYSTAL
      end
    end

    describe "configuration" do
      it "uses the configured names only" do
        expect_issue custom, <<-CRYSTAL, msg: msg
          File.write(pin_file, pin)
          # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "drops the default names when names are configured" do
        expect_no_issues custom, <<-CRYSTAL
          File.write(token_file, token)
          CRYSTAL
      end
    end

    describe "skipped code" do
      it "skips spec files" do
        expect_no_issues low, <<-CRYSTAL, path: "src/thing_spec.cr"
          File.write(token_file, token)
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues low, <<-CRYSTAL
          macro save
            File.write(token_file, token)
          end
          CRYSTAL
      end
    end
  end
end
