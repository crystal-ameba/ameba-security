require "../../spec_helper"

module Ameba::Security::Support
  describe SecretNames do
    describe ".words" do
      it "splits at separators" do
        SecretNames.words("api_key").should eq %w[api key]
        SecretNames.words("api-key").should eq %w[api key]
        SecretNames.words("config/api.key").should eq %w[config api key]
      end

      it "splits at a change of case" do
        SecretNames.words("DbPassword").should eq %w[db password]
        SecretNames.words("dbPassword").should eq %w[db password]
        SecretNames.words("APIKey").should eq %w[api key]
      end

      it "lowers the case" do
        SecretNames.words("API_KEY").should eq %w[api key]
        SecretNames.words("TOKEN").should eq %w[token]
      end

      it "keeps digits with their word" do
        SecretNames.words("sha256_digest").should eq %w[sha256 digest]
      end
    end

    describe SecretNames::Matcher do
      matcher = SecretNames::Matcher.new(SecretNames::DEFAULT_SECRET_WORDS, SecretNames::DEFAULT_QUALIFIER_WORDS)

      it "matches whole words in any case" do
        %w[api_key API_KEY DbPassword TOKEN session_token DB_PASS passwd].each do |name|
          matcher.secret?(name).should be_true
        end
      end

      it "does not match a word that only contains a secret word" do
        %w[tokenizer passenger desert tokens secretary].each do |name|
          matcher.secret?(name).should be_false
        end
      end

      it "matches a name of several words as a sequence" do
        matcher.secret?("stripe_api_key").should be_true
        matcher.secret?("api_version_key").should be_false
      end

      it "does not match a name that ends in a qualifier" do
        %w[token_ttl secret_file api_key_path TOKEN_HEADER password_length].each do |name|
          matcher.secret?(name).should be_false
        end
      end

      it "does not match a name that ends in email, issuer or audience" do
        %w[guest_token_email PASSWORD_RESET_EMAIL tokenIssuer access_token_audience].each do |name|
          matcher.secret?(name).should be_false
        end
      end

      it "matches a secret of an email address, an issuer or an audience" do
        %w[email_token EMAIL_PASSWORD issuerPrivateKey audience_token user_email_token].each do |name|
          matcher.secret?(name).should be_true
        end
      end

      it "keeps a secret word that is not at the end" do
        matcher.secret?("path_to_token").should be_true
        matcher.secret?("app_name_secret").should be_true
      end

      it "matches an extension entry at the end of the name only" do
        files = SecretNames::Matcher.new([".pem", ".key"], [".pub"])
        files.secret?("server.key").should be_true
        files.secret?("config/server.pem").should be_true
        files.secret?("backup.keys").should be_false
        files.secret?("hid.keyboard").should be_false
        files.secret?("server.key.pub").should be_false
      end

      it "answers for names given on the call" do
        matcher.named?("file_sha256", ["sha256"]).should be_true
        matcher.named?("assumption", ["sum"]).should be_false
        matcher.qualified?("token_size").should be_true
      end
    end

    describe "defaults of the rules" do
      it "keep the shared secret words" do
        defaults = [
          Ameba::Rule::Security::SecretEnvFallback.new.secret_names,
          Ameba::Rule::Security::TimingUnsafeComparison.new.secret_names,
          Ameba::Rule::Security::SecretFileDefaultPermissions.new.secret_names,
        ]
        defaults.each do |names|
          (SecretNames::DEFAULT_SECRET_WORDS - names).should be_empty
        end
      end

      it "keep the shared qualifier words where they apply" do
        [Ameba::Rule::Security::SecretEnvFallback.new.not_secret_names, Ameba::Rule::Security::TimingUnsafeComparison.new.not_secret_names].each do |names|
          (SecretNames::DEFAULT_QUALIFIER_WORDS - names).should be_empty
        end
      end
    end
  end
end
