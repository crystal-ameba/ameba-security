require "../../../spec_helper"

module Ameba::Rule::Security
  describe BidiControlCharacter do
    msg = BidiControlCharacter::MSG
    subject = BidiControlCharacter.new
    medium = BidiControlCharacter.from_yaml("MinConfidence: Medium")
    override = "\u{202E}"
    isolate = "\u{2066}"
    pop_isolate = "\u{2069}"

    describe "places that the parser accepts" do
      it "flags a character in a string" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = "a#{override}b"
              # ^ error: %{msg}
          CRYSTAL
      end

      it "flags a character in a comment" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = 1 # a#{override}b
                 # ^ error: %{msg}
          CRYSTAL
      end

      it "flags a character in a char literal" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = '#{override}'
             # ^ error: %{msg}
          CRYSTAL
      end

      it "flags a character in a heredoc" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = <<-EOS
            a#{override}b
           # ^ error: %{msg}
            EOS
          CRYSTAL
      end

      it "flags a character in a quoted symbol" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = :"a#{override}b"
               # ^ error: %{msg}
          CRYSTAL
      end

      it "flags a character in a regex literal" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = /a#{override}b/
              # ^ error: %{msg}
          CRYSTAL
      end

      it "flags a character in a percent literal" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = %w(a#{override}b)
                # ^ error: %{msg}
          CRYSTAL
      end

      it "flags a character at the end of an identifier" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          foo#{override} = 1
           # ^ error: %{msg}
          CRYSTAL
      end
    end

    describe "characters" do
      it "flags an isolate character" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = "a#{isolate}b"
              # ^ error: %{msg}
          CRYSTAL
      end

      it "flags the last character of the range" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = "a#{pop_isolate}b"
              # ^ error: %{msg}
          CRYSTAL
      end

      it "flags a line with several characters once, at the first one" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = "a#{override}b#{isolate}c#{pop_isolate}d"
              # ^ error: %{msg}
          CRYSTAL
      end

      it "flags each line that has characters" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = "#{override}#{isolate}"
             # ^ error: %{msg}
          y = "a#{isolate}b#{pop_isolate}"
              # ^ error: %{msg}
          CRYSTAL
      end

      it "flags a character with text after a space" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = 1 # a#{override} b
                 # ^ error: %{msg}
          CRYSTAL
      end

      it "does not flag other invisible characters" do
        expect_no_issues subject, %(x = "a\u{200B}b\u{202F}c\u{2060}d")
      end
    end

    describe "safe code" do
      it "does not flag an escape" do
        expect_no_issues subject, %q(x = "a\u{202E}b")
      end

      it "does not flag a character that ends its line" do
        expect_no_issues subject, "x = 1 # #{override}\ny = 2"
      end

      it "does not flag characters with only spaces after them" do
        expect_no_issues subject, "x = 1 # #{isolate}#{pop_isolate}  "
      end

      it "does not flag plain text" do
        expect_no_issues subject, %(x = "naïve café 日本語")
      end

      it "does not flag a template in another encoding" do
        expect_no_issues subject, "<p>caf\xE9</p>", path: "src/page.ecr"
      end
    end

    describe "confidence" do
      it "reports at the default level" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = "a#{override}b"
              # ^ error: %{msg}
          CRYSTAL
      end

      it "reports when a lower level is chosen" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          x = "a#{override}b"
              # ^ error: %{msg}
          CRYSTAL
      end
    end

    describe "non-production files" do
      it "skips spec files" do
        expect_no_issues subject, %(x = "a#{override}b"), path: "src/thing_spec.cr"
      end

      it "skips test folders" do
        expect_no_issues subject, %(x = "a#{override}b"), path: "test/thing.cr"
      end
    end
  end
end
