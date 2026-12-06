require "../../../spec_helper"

module Ameba::Rule::Security
  describe LowBcryptCost do
    subject = LowBcryptCost.new

    describe "low costs" do
      it "flags a named cost on Password.create" do
        expect_issue subject, <<-CRYSTAL, msg: "Bcrypt cost 4 is too low for password hashing; use 10 or more"
          hash = Crypto::Bcrypt::Password.create(password, cost: 4)
                                                               # ^ error: %{msg}
          CRYSTAL
      end

      it "flags a positional cost on Password.create" do
        expect_issue subject, <<-CRYSTAL, msg: "Bcrypt cost 6 is too low for password hashing; use 10 or more"
          hash = Crypto::Bcrypt::Password.create(password, 6)
                                                         # ^ error: %{msg}
          CRYSTAL
      end

      it "flags the third argument of Bcrypt.new" do
        expect_issue subject, <<-CRYSTAL, msg: "Bcrypt cost 8 is too low for password hashing; use 10 or more"
          hash = Crypto::Bcrypt.new(password, salt, 8)
                                                  # ^ error: %{msg}
          CRYSTAL
      end

      it "flags the second argument of hash_secret" do
        expect_issue subject, <<-CRYSTAL, msg: "Bcrypt cost 5 is too low for password hashing; use 10 or more"
          hash = Crypto::Bcrypt.hash_secret(password, 5)
                                                    # ^ error: %{msg}
          CRYSTAL
      end

      it "flags a cost held by a constant of the same file" do
        expect_issue subject, <<-CRYSTAL, msg: "Bcrypt cost 4 is too low for password hashing; use 10 or more"
          COST = 4
          hash = Crypto::Bcrypt::Password.create(password, cost: COST)
                                                               # ^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "safe code" do
      it "does not flag a cost at or above the minimum" do
        expect_no_issues subject, <<-CRYSTAL
          a = Crypto::Bcrypt::Password.create(password, cost: 10)
          b = Crypto::Bcrypt::Password.create(password, 12)
          c = Crypto::Bcrypt.new(password, salt, 14)
          CRYSTAL
      end

      it "flags a cost just below the minimum" do
        expect_issue subject, <<-CRYSTAL, msg: "Bcrypt cost 9 is too low for password hashing; use 10 or more"
          hash = Crypto::Bcrypt::Password.create(password, cost: 9)
                                                               # ^ error: %{msg}
          CRYSTAL
      end

      it "flags a cost through an alias of the password class" do
        expect_issue subject, <<-CRYSTAL, msg: "Bcrypt cost 4 is too low for password hashing; use 10 or more"
          alias Hasher = Crypto::Bcrypt::Password
          hash = Hasher.create(password, cost: 4)
                                             # ^ error: %{msg}
          CRYSTAL
      end

      it "does not flag the default cost" do
        expect_no_issues subject, <<-CRYSTAL
          a = Crypto::Bcrypt::Password.create(password, cost: Crypto::Bcrypt::DEFAULT_COST)
          b = Crypto::Bcrypt::Password.create(password)
          CRYSTAL
      end

      it "does not flag a cost from a variable, a call or configuration" do
        expect_no_issues subject, <<-CRYSTAL
          a = Crypto::Bcrypt::Password.create(password, cost: cost)
          b = Crypto::Bcrypt::Password.create(password, cost: config.cost)
          c = Crypto::Bcrypt::Password.create(password, cost: ENV["COST"].to_i)
          d = Crypto::Bcrypt::Password.create(password, cost: Settings::COST)
          CRYSTAL
      end

      it "does not flag other receivers" do
        expect_no_issues subject, <<-CRYSTAL
          a = Other::Bcrypt::Password.create(password, cost: 4)
          alias Hasher = Other::Password
          c = Hasher.create(password, cost: 4)
          b = Crypto::Bcrypt::Password.new(hash)
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/hash_spec.cr"
          hash = Crypto::Bcrypt::Password.create(password, cost: 4)
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro build
            Crypto::Bcrypt::Password.create(password, cost: 4)
          end
          CRYSTAL
      end
    end

    describe "configuration" do
      it "uses MinCost as the limit" do
        rule = LowBcryptCost.from_yaml("MinCost: 12")
        expect_issue rule, <<-CRYSTAL, msg: "Bcrypt cost 11 is too low for password hashing; use 12 or more"
          hash = Crypto::Bcrypt::Password.create(password, cost: 11)
                                                               # ^^ error: %{msg}
          CRYSTAL
      end

      it "keeps reporting at a lower minimum confidence" do
        rule = LowBcryptCost.from_yaml("MinConfidence: Low")
        expect_issue rule, <<-CRYSTAL, msg: "Bcrypt cost 4 is too low for password hashing; use 10 or more"
          hash = Crypto::Bcrypt::Password.create(password, cost: 4)
                                                               # ^ error: %{msg}
          CRYSTAL
      end
    end
  end
end
