require "../../../spec_helper"

module Ameba::Rule::Security
  describe UnsanitizedMarkdown do
    high = UnsanitizedMarkdown::MSG
    soft = UnsanitizedMarkdown::MSG_SOURCE
    subject = UnsanitizedMarkdown.new
    medium = UnsanitizedMarkdown.from_yaml("MinConfidence: Medium")

    describe "request data" do
      it "flags request data at high confidence" do
        expect_issue subject, <<-CRYSTAL, msg: high
          html = Markd.to_html(params["body"])
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data that goes through a local variable" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def render_body(env)
            text = env.params.body["text"]
            Markd.to_html(text, Markd::Options.new(smart: true))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a routed parameter" do
        expect_issue subject, <<-CRYSTAL, msg: high
          @[Route::POST("/preview")]
          def preview(text : String)
            Markd.to_html(text)
          # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags request data from an extra source" do
        rule = UnsanitizedMarkdown.from_yaml("ExtraSources: [current_text]")
        expect_issue rule, <<-CRYSTAL, msg: high
          html = Markd.to_html(current_text)
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "other sources" do
      it "ignores an unknown source by default" do
        expect_no_issues subject, <<-CRYSTAL
          def render_note(note)
            Markd.to_html(note.content)
          end
          CRYSTAL
      end

      it "flags an unknown source at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          def render_note(note)
            Markd.to_html(note.content)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags an unknown source rendered with other options" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          def render_note(note)
            options = Markd::Options.new(smart: true)
            content = Markd.to_html(note.content, options)
                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            content
          end
          CRYSTAL
      end
    end

    describe "safe rendering" do
      it "ignores safe options written inline" do
        expect_no_issues medium, <<-CRYSTAL
          html = Markd.to_html(params["body"], Markd::Options.new(safe: true))
          CRYSTAL
      end

      it "ignores safe options held in a local variable" do
        expect_no_issues medium, <<-CRYSTAL
          def render_body(env)
            options = Markd::Options.new(safe: true, smart: true)
            Markd.to_html(env.params.body["text"], options)
          end
          CRYSTAL
      end

      it "ignores safe options held in a constant of the same file" do
        expect_no_issues medium, <<-CRYSTAL
          module Notes
            SAFE = Markd::Options.new(safe: true)

            def self.render(text)
              Markd.to_html(text, SAFE)
            end
          end
          CRYSTAL
      end

      it "ignores options that are made safe with a setter" do
        expect_no_issues medium, <<-CRYSTAL
          def render_body(text)
            options = Markd::Options.new
            options.safe = true
            Markd.to_html(text, options)
          end
          CRYSTAL
      end

      it "flags options with safe set to false" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          def render_body(text)
            Markd.to_html(text, Markd::Options.new(safe: false))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "sanitisers" do
      it "ignores a result passed to a sanitizer" do
        expect_no_issues medium, <<-CRYSTAL
          def render_body(env)
            sanitizer.process(Markd.to_html(env.params.body["text"]))
          end
          CRYSTAL
      end

      it "ignores a result that a local variable passes to a sanitizer" do
        expect_no_issues medium, <<-CRYSTAL
          def render_body(env)
            html = Markd.to_html(env.params.body["text"])
            policy.process(html)
          end
          CRYSTAL
      end

      it "ignores a result that is sanitised by a method call on it" do
        expect_no_issues medium, <<-CRYSTAL
          def render_body(text)
            html = Markd.to_html(text)
            html.sanitize_html
          end
          CRYSTAL
      end

      it "flags a result that another variable passes to a sanitizer" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          def render_body(text, other)
            html = Markd.to_html(text)
                 # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
            sanitize(other)
            html
          end
          CRYSTAL
      end

      it "accepts a configured sanitizer" do
        rule = UnsanitizedMarkdown.from_yaml("MinConfidence: Medium\nSanitizers: [Clean.html]")
        expect_no_issues rule, <<-CRYSTAL
          def render_body(text)
            Clean.html(Markd.to_html(text))
          end
          CRYSTAL
      end

      it "no longer uses the default sanitizers when they are replaced" do
        rule = UnsanitizedMarkdown.from_yaml("MinConfidence: Medium\nSanitizers: [Clean.html]")
        expect_issue rule, <<-CRYSTAL, msg: soft
          def render_body(text)
            sanitize(Markd.to_html(text))
                   # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "trusted sources" do
      it "ignores a literal" do
        expect_no_issues medium, <<-CRYSTAL
          html = Markd.to_html("# Title")
          CRYSTAL
      end

      it "ignores a constant" do
        expect_no_issues medium, <<-CRYSTAL
          html = Markd.to_html(ABOUT)
          CRYSTAL
      end

      it "ignores a file read" do
        expect_no_issues medium, <<-CRYSTAL
          html = Markd.to_html(File.read("docs/about.md"))
          page = Markd.to_html(ARGF.gets_to_end)
          CRYSTAL
      end

      it "ignores a build time file read" do
        expect_no_issues medium, <<-CRYSTAL
          html = Markd.to_html({{ read_file("docs/about.md") }})
          CRYSTAL
      end

      it "ignores a variable that holds a file read" do
        expect_no_issues medium, <<-CRYSTAL
          def page
            text = File.read("docs/about.md")
            Markd.to_html(text)
          end
          CRYSTAL
      end

      it "flags a file whose content is mixed with other data" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          def page(name)
            Markd.to_html(File.read("docs/") + name)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "configuration" do
      it "accepts other renderers" do
        rule = UnsanitizedMarkdown.from_yaml("Renderers: [Notes.render]")
        expect_issue rule, <<-CRYSTAL, msg: high
          html = Notes.render(params["body"])
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/notes_spec.cr"
          html = Markd.to_html(params["body"])
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro render(text)
            Markd.to_html(params["body"])
          end
          CRYSTAL
      end
    end
  end
end
