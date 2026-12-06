require "../../../spec_helper"

module Ameba::Rule::Security
  describe RawHtmlOutput do
    request_msg = RawHtmlOutput::MSG_REQUEST
    msg = RawHtmlOutput::MSG
    text_msg = RawHtmlOutput::MSG_TEXT
    subject = RawHtmlOutput.new
    medium = RawHtmlOutput.from_yaml("MinConfidence: Medium")
    low = RawHtmlOutput.from_yaml("MinConfidence: Low")

    describe "request data" do
      it "flags request data at high confidence" do
        expect_issue subject, <<-CRYSTAL, msg: request_msg
          def bio(env)
            raw env.params.body["bio"]
              # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags request data that goes through a local variable" do
        expect_issue subject, <<-CRYSTAL, msg: request_msg
          def bio(env)
            text = env.params.query["q"]
            raw(text)
              # ^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags request data inside an interpolation" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          def bio(env)
            raw "<b>#{env.params.query["q"]}</b>"
                    # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags request data inside a concatenation" do
        expect_issue subject, <<-CRYSTAL, msg: request_msg
          def bio(env)
            raw "<b>" + env.params.query["q"] + "</b>"
                      # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a routed parameter" do
        expect_issue subject, <<-CRYSTAL, msg: request_msg
          @[Route::GET("/hello")]
          def hello(name : String)
            raw name
              # ^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags request data from an extra source" do
        rule = RawHtmlOutput.from_yaml("ExtraSources: [current_text]")
        expect_issue rule, <<-CRYSTAL, msg: request_msg
          raw current_text
            # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a custom raw helper" do
        rule = RawHtmlOutput.from_yaml("RawHelpers: [unsafe_html]")
        expect_issue rule, <<-CRYSTAL, msg: request_msg
          unsafe_html params["bio"]
                    # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "text fields" do
      it "ignores a text field by default" do
        expect_no_issues subject, <<-CRYSTAL
          def show(user)
            raw user.bio
          end
          CRYSTAL
      end

      it "flags a text field at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: text_msg
          def show(user)
            raw user.bio
              # ^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a text field with a fallback at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: text_msg
          def show(user)
            raw user.name || ""
              # ^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a text field on the right of a fallback at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: text_msg
          def show(user)
            raw "" || user.name
              # ^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a text field piece of an interpolation at medium confidence" do
        expect_issue medium, <<-'CRYSTAL', msg: text_msg
          def show(user)
            raw "<i>#{user.title}</i>"
                    # ^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "uses the configured text field names" do
        rule = RawHtmlOutput.from_yaml("MinConfidence: Medium\nTextFieldNames: [nickname]")
        expect_issue rule, <<-CRYSTAL, msg: text_msg
          raw user.nickname
            # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_no_issues rule, <<-CRYSTAL
          raw user.bio
          CRYSTAL
      end
    end

    describe "other values" do
      it "ignores an unknown value at medium confidence" do
        expect_no_issues medium, <<-CRYSTAL
          def show(item)
            raw item.markup
          end
          CRYSTAL
      end

      it "flags an unknown value at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def show(item)
            raw item.markup
              # ^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags the unknown piece of an interpolation at low confidence" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          def show(item)
            raw "<i>#{item.markup}</i>"
                    # ^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a fallback with an unknown side at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def show(item)
            raw item.markup || ""
              # ^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores a fallback with two safe sides" do
        expect_no_issues low, <<-CRYSTAL
          def show
            raw ICON || "<hr>"
          end
          CRYSTAL
      end
    end

    describe "safe values" do
      it "ignores a string literal" do
        expect_no_issues low, <<-CRYSTAL
          raw "<br>"
          CRYSTAL
      end

      it "ignores a constant" do
        expect_no_issues low, <<-CRYSTAL
          raw ICON
          CRYSTAL
      end

      it "ignores a number" do
        expect_no_issues low, <<-CRYSTAL
          raw 42
          CRYSTAL
      end

      it "ignores a local that holds a literal" do
        expect_no_issues low, <<-CRYSTAL
          def show
            markup = "<hr>"
            raw markup
          end
          CRYSTAL
      end

      it "ignores a value passed through an escape helper" do
        expect_no_issues low, <<-CRYSTAL
          def show(env)
            raw HTML.escape(env.params.query["q"])
            raw sanitize(env.params.query["q"])
          end
          CRYSTAL
      end

      it "ignores the result of a safe helper" do
        expect_no_issues low, <<-CRYSTAL
          def show(user)
            raw render("card", user)
          end
          CRYSTAL
      end

      it "ignores a string built only from safe pieces" do
        expect_no_issues low, <<-'CRYSTAL'
          def show(env)
            raw "<b>#{h(env.params.query["q"])}</b>#{ICON}" + "<br>"
          end
          CRYSTAL
      end

      it "ignores a numeric id" do
        expect_no_issues low, <<-'CRYSTAL'
          def show(user)
            raw "<a name=\"#{user.id}\"></a>"
          end
          CRYSTAL
      end
    end

    describe "call shapes" do
      it "ignores a call with a receiver" do
        expect_no_issues low, <<-CRYSTAL
          page.raw params["bio"]
          CRYSTAL
      end

      it "ignores a call with more than one argument" do
        expect_no_issues low, <<-CRYSTAL
          raw params["bio"], 2
          CRYSTAL
      end

      it "ignores a call without an argument" do
        expect_no_issues low, <<-CRYSTAL
          raw
          CRYSTAL
      end

      it "ignores a call with a named argument" do
        expect_no_issues low, <<-CRYSTAL
          raw params["bio"], indent: 2
          CRYSTAL
      end

      it "ignores a call with a block" do
        expect_no_issues low, <<-CRYSTAL
          raw(params["bio"]) { |io| io << "x" }
          CRYSTAL
      end

      it "ignores another method name" do
        expect_no_issues low, <<-CRYSTAL
          text params["bio"]
          CRYSTAL
      end
    end

    describe "scope" do
      it "ignores spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "spec/page_spec.cr"
          raw params["bio"]
          CRYSTAL
      end

      it "ignores macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro show
            raw params["bio"]
          end
          CRYSTAL
      end
    end
  end
end
