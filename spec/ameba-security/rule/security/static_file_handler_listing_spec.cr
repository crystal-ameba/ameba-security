require "../../../spec_helper"

module Ameba::Rule::Security
  describe StaticFileHandlerListing do
    default_msg = StaticFileHandlerListing::MSG_DEFAULT
    explicit_msg = StaticFileHandlerListing::MSG_EXPLICIT
    kemal_msg = StaticFileHandlerListing::MSG_KEMAL
    high = StaticFileHandlerListing.from_yaml("MinConfidence: High")
    medium = StaticFileHandlerListing.from_yaml("MinConfidence: Medium")
    low = StaticFileHandlerListing.from_yaml("MinConfidence: Low")

    describe "high level" do
      it "reports nothing" do
        expect_no_issues high, <<-CRYSTAL
          x = HTTP::StaticFileHandler.new("./public")
          y = HTTP::StaticFileHandler.new("./public", directory_listing: true)
          CRYSTAL
      end
    end

    describe "listing by default at medium" do
      it "flags a handler with only a directory" do
        expect_issue medium, <<-CRYSTAL, msg: default_msg
          x = HTTP::StaticFileHandler.new("./public")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a handler with two positional arguments" do
        expect_issue medium, <<-CRYSTAL, msg: default_msg
          x = HTTP::StaticFileHandler.new("./public", false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a handler with a named fallthrough only" do
        expect_issue medium, <<-CRYSTAL, msg: default_msg
          x = HTTP::StaticFileHandler.new("./public", fallthrough: false)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "finds the class through a leading separator and through an alias" do
        expect_issue medium, <<-CRYSTAL, msg: default_msg
          x = ::HTTP::StaticFileHandler.new("./public")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: default_msg
          alias Files = HTTP::StaticFileHandler
          x = Files.new("./public")
            # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "explicit listing at low" do
      it "flags a literal true as a named argument" do
        expect_issue low, <<-CRYSTAL, msg: explicit_msg
          x = HTTP::StaticFileHandler.new("./public", directory_listing: true)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a literal true as the third positional argument" do
        expect_issue low, <<-CRYSTAL, msg: explicit_msg
          x = HTTP::StaticFileHandler.new("./public", true, true)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "is not shown at medium" do
        expect_no_issues medium, <<-CRYSTAL
          x = HTTP::StaticFileHandler.new("./public", directory_listing: true)
          CRYSTAL
      end
    end

    describe "the Kemal setting at low" do
      it "flags dir_listing set to true" do
        expect_issue low, <<-CRYSTAL, msg: kemal_msg
          serve_static({"gzip" => true, "dir_listing" => true})
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the setter of the configuration" do
        expect_issue low, <<-CRYSTAL, msg: kemal_msg
          Kemal.config.serve_static = {"dir_listing" => true}
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows the default and a literal false" do
        expect_no_issues low, <<-CRYSTAL
          serve_static({"gzip" => true, "dir_listing" => false})
          serve_static false
          CRYSTAL
      end

      it "does not flag the Kemal handler class, which ignores the constructor argument" do
        expect_no_issues low, <<-CRYSTAL
          x = Kemal::StaticFileHandler.new("./public")
          y = Kemal::StaticFileHandler.new("./public", directory_listing: true)
          CRYSTAL
      end
    end

    describe "exclusions" do
      it "does not flag directory_listing: false" do
        expect_no_issues low, <<-CRYSTAL
          x = HTTP::StaticFileHandler.new("./public", directory_listing: false)
          CRYSTAL
      end

      it "does not flag a third positional false" do
        expect_no_issues low, <<-CRYSTAL
          x = HTTP::StaticFileHandler.new("./public", true, false)
          CRYSTAL
      end

      it "does not flag a value that is not a literal" do
        expect_no_issues low, <<-CRYSTAL
          x = HTTP::StaticFileHandler.new("./public", directory_listing: CONFIG.listing)
          y = HTTP::StaticFileHandler.new("./public", true, listing)
          CRYSTAL
      end

      it "does not flag a class of a project with the same last name" do
        expect_no_issues low, <<-CRYSTAL
          x = Assets::StaticFileHandler.new("./public")
          y = StaticFileHandler.new("./public")
          CRYSTAL
      end

      it "does not flag a class that inherits from the handler" do
        expect_no_issues low, <<-CRYSTAL
          class Static < HTTP::StaticFileHandler
          end
          CRYSTAL
      end

      it "does not flag other classes" do
        expect_no_issues low, <<-CRYSTAL
          x = HTTP::Server.new("./public")
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues low, <<-CRYSTAL, path: "src/thing_spec.cr"
          x = HTTP::StaticFileHandler.new("./public")
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues low, <<-CRYSTAL
          macro mount(dir)
            HTTP::StaticFileHandler.new({{ dir }})
          end
          CRYSTAL
      end
    end
  end
end
