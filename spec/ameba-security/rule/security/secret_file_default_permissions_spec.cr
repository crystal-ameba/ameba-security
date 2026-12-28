require "../../../spec_helper"

module Ameba::Rule::Security
  describe SecretFileDefaultPermissions do
    msg = SecretFileDefaultPermissions::MSG
    high = SecretFileDefaultPermissions.from_yaml("MinConfidence: High")
    low = SecretFileDefaultPermissions.from_yaml("MinConfidence: Low")
    custom = SecretFileDefaultPermissions.from_yaml("{MinConfidence: Low, SecretNames: [pin]}")

    describe "high level" do
      it "reports nothing" do
        expect_no_issues high, <<-CRYSTAL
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

      it "flags File.new for writing" do
        expect_issue low, <<-CRYSTAL, msg: msg
          file = File.new(secret_path, "w")
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag File.new for reading or for update of an existing file" do
        expect_no_issues low, <<-CRYSTAL
          File.new(secret_path)
          File.new(secret_path, "r+")
          CRYSTAL
      end

      it "flags a folder created with the default mode" do
        expect_issue low, <<-CRYSTAL, msg: msg
          Dir.mkdir(secret_dir)
          # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          Dir.mkdir_p(File.join(home, "token_store"))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a folder created with an open mode" do
        expect_issue low, <<-CRYSTAL, msg: msg
          Dir.mkdir(secret_dir, 0o755)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          Dir.mkdir_p(secret_dir, mode: 0o777)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag a folder with an owner-only mode" do
        expect_no_issues low, <<-CRYSTAL
          Dir.mkdir(secret_dir, 0o700)
          Dir.mkdir_p(secret_dir, mode: 0o700)
          CRYSTAL
      end

      it "does not flag a folder whose name is no secret" do
        expect_no_issues low, <<-CRYSTAL
          Dir.mkdir(reports_dir)
          CRYSTAL
      end

      it "follows a path built with the Path operator" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write(Path["home"] / "token", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "follows a path built with Path#join" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write(Path.new(home).join("credentials.json"), data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "follows a path kept in a local variable" do
        expect_issue low, <<-CRYSTAL, msg: msg
          path = Path.new(home) / "api_key.txt"
          File.write(path, data)
          # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag a path built from plain names" do
        expect_no_issues low, <<-CRYSTAL
          File.write(Path["home"] / "report.txt", data)
          CRYSTAL
      end

      it "finds a name by its words" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write("api_key.txt", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          File.write(dbPasswordFile, data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag a name that only contains a secret word" do
        expect_no_issues low, <<-CRYSTAL
          File.write("tokenizer_output.txt", data)
          File.write(passenger_list, data)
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

      it "flags a permissions object that lets the group in" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write(token_file, token, perm: File::Permissions.new(0o644))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag a permissions object for the owner only" do
        expect_no_issues low, <<-CRYSTAL
          File.write(token_file, token, perm: File::Permissions.new(0o600))
          CRYSTAL
      end

      it "evaluates a combination of the documented flags" do
        expect_no_issues low, <<-CRYSTAL
          File.write(token_file, token, perm: File::Permissions::OwnerRead | File::Permissions::OwnerWrite)
          File.write(token_file, token, perm: File::Permissions::OwnerAll)
          CRYSTAL
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write(token_file, token, perm: File::Permissions::OwnerRead | File::Permissions::GroupRead)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          File.write(token_file, token, perm: File::Permissions::All)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "evaluates a constant of the file" do
        expect_no_issues low, <<-CRYSTAL
          PRIVATE = File::Permissions.new(0o600)
          File.write(token_file, token, perm: PRIVATE)
          CRYSTAL
        expect_issue low, <<-CRYSTAL, msg: msg
          OPEN = 0o644
          File.write(token_file, token, perm: OPEN)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "evaluates a local variable" do
        expect_no_issues low, <<-CRYSTAL
          mode = File::Permissions.new(0o600)
          File.write(token_file, token, perm: mode)
          CRYSTAL
      end

      it "does not flag a type with the same last name" do
        expect_no_issues low, <<-CRYSTAL
          Other::File.write(token_file, token)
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

      it "flags a cache of a token" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write(token_cache_path, data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a key file by its extension" do
        expect_issue low, <<-CRYSTAL, msg: msg
          File.write("cache/server.key", data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "uses the configured not secret names" do
        rule = SecretFileDefaultPermissions.from_yaml("{MinConfidence: Low, NotSecretNames: [handle]}")
        expect_no_issues rule, <<-CRYSTAL
          File.write(token_handle, data)
          CRYSTAL
        expect_issue rule, <<-CRYSTAL, msg: msg
          File.write(File.join(token_dir, "list.txt"), data)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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

    describe "a file restricted with File.chmod" do
      it "allows a file that the same method restricts with File.chmod" do
        expect_no_issues low, <<-CRYSTAL
          def save(key)
            File.write(token_path, key)
            File.chmod(token_path, 0o600)
          end

          def store(creds)
            File.chmod(TOKEN_FILE, File::Permissions.new(0o400))
            File.open(TOKEN_FILE, "w") { |file| file.puts creds }
          end
          CRYSTAL
      end

      it "flags a file when File.chmod leaves it readable or is for another file" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def save(key)
            File.write(token_path, key)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            File.chmod(token_path, 0o644)
          end

          def store(key)
            File.write(token_path, key)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            File.chmod(other_path, 0o600)
          end

          def keep(key)
            File.write(secret_path, key)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end

          def restrict
            File.chmod(secret_path, 0o600)
          end
          CRYSTAL
      end
    end

    describe "a value that makes a file name unique" do
      it "does not read a value after other text in a file name as a secret word" do
        expect_no_issues low, <<-'CRYSTAL'
          token = Random::Secure.hex(6)
          File.write(File.join(Dir.tempdir, "upload-#{token}.png"), bytes)
          path = parent / ".backup-#{token}-owned"
          Dir.mkdir path
          File.write("#{dir}/#{name}#{token}", bytes)
          CRYSTAL
      end

      it "flags a value that starts a part of an interpolated path" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          File.write("#{token_file}.tmp", token)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          File.write("#{dir}/#{token_name}", token)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          File.write("#{dir}/token-#{id}.json", token)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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
