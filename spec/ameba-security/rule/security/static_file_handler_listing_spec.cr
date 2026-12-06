require "../../../spec_helper"

module Ameba::Rule::Security
  describe StaticFileHandlerListing do
    msg = StaticFileHandlerListing::MSG
    subject = StaticFileHandlerListing.new

    describe "listing shapes" do
      it "flags a handler with only a directory" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = HTTP::StaticFileHandler.new("./public")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Static file handler lists directory contents by default; pass `directory_listing: false`
          CRYSTAL
      end

      it "flags a handler with two positional arguments" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = Lucky::StaticFileHandler.new("./public", false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Static file handler lists directory contents by default; pass `directory_listing: false`
          CRYSTAL
      end

      it "flags a handler with a named fallthrough only" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = HTTP::StaticFileHandler.new("./public", fallthrough: false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Static file handler lists directory contents by default; pass `directory_listing: false`
          CRYSTAL
      end

      it "flags a literal true as a named argument" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = HTTP::StaticFileHandler.new("./public", directory_listing: true)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Static file handler lists directory contents by default; pass `directory_listing: false`
          CRYSTAL
      end

      it "flags a literal true as the third positional argument" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = HTTP::StaticFileHandler.new("./public", true, true)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Static file handler lists directory contents by default; pass `directory_listing: false`
          CRYSTAL
      end
    end

    describe "exclusions" do
      it "does not flag directory_listing: false" do
        expect_no_issues subject, <<-CRYSTAL
          x = HTTP::StaticFileHandler.new("./public", directory_listing: false)
          CRYSTAL
      end

      it "does not flag a third positional false" do
        expect_no_issues subject, <<-CRYSTAL
          x = HTTP::StaticFileHandler.new("./public", true, false)
          CRYSTAL
      end

      it "does not flag a value that is not a literal" do
        expect_no_issues subject, <<-CRYSTAL
          x = HTTP::StaticFileHandler.new("./public", directory_listing: CONFIG.listing)
          y = HTTP::StaticFileHandler.new("./public", true, listing)
          CRYSTAL
      end

      it "does not flag the Kemal handler" do
        expect_no_issues subject, <<-CRYSTAL
          x = Kemal::StaticFileHandler.new("./public")
          CRYSTAL
      end

      it "does not flag a class that inherits from the handler" do
        expect_no_issues subject, <<-CRYSTAL
          class Static < HTTP::StaticFileHandler
          end
          CRYSTAL
      end

      it "does not flag other classes" do
        expect_no_issues subject, <<-CRYSTAL
          x = HTTP::Server.new("./public")
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/thing_spec.cr"
          x = HTTP::StaticFileHandler.new("./public")
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro mount(dir)
            HTTP::StaticFileHandler.new({{ dir }})
          end
          CRYSTAL
      end
    end
  end
end
