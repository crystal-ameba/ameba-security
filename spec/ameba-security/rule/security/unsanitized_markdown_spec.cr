require "../../../spec_helper"

module Ameba::Rule::Security
  describe UnsanitizedMarkdown do
    high = UnsanitizedMarkdown::MSG
    soft = UnsanitizedMarkdown::MSG_SOURCE
    may = UnsanitizedMarkdown::MSG_MAY
    file_msg = UnsanitizedMarkdown::MSG_FILE
    processed = UnsanitizedMarkdown::MSG_PROCESSED
    subject = UnsanitizedMarkdown.new
    medium = UnsanitizedMarkdown.from_yaml("MinConfidence: Medium")
    low = UnsanitizedMarkdown.from_yaml("MinConfidence: Low")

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
          @[AC::Route::POST("/preview")]
          def preview(text : String)
            Markd.to_html(text)
          # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports request data that went through a method of the project one level lower" do
        expect_no_issues subject, <<-CRYSTAL
          html = Markd.to_html(clean_text(params["body"]))
          CRYSTAL
        expect_issue medium, <<-CRYSTAL, msg: may
          html = Markd.to_html(clean_text(params["body"]))
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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

    describe "a record field rendered into the page" do
      field = UnsanitizedMarkdown::MSG_FIELD

      it "flags a field inside a raw helper" do
        expect_issue subject, <<-CRYSTAL, msg: field
          def content
            raw Markd.to_html(post.body)
              # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            raw Markd.to_html @post.body
              # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a field inside an output tag of a template" do
        expect_issue subject, <<-ECR, path: "views/show.html.ecr", msg: field
          <div><%= Markd.to_html(@issue.description) %></div>
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "keeps a field that is not written into the page at medium confidence" do
        code = <<-CRYSTAL
          def render(post)
            html = Markd.to_html(post.body)
            text Markd.to_html(post.body)
          end
          CRYSTAL
        expect_no_issues subject, code
        medium.catch(Ameba::Source.new(code, "src/page.cr")).issues.map(&.message).should eq [soft, soft]
      end

      it "keeps a value that is not a field at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          def content
            raw Markd.to_html(render_template(post))
            raw Markd.to_html(source)
          end
          CRYSTAL
      end

      it "allows a sanitised or safely rendered field" do
        expect_no_issues subject, <<-CRYSTAL
          def content
            raw Markd.to_html(post.body, Markd::Options.new(safe: true))
            raw HTML.escape(Markd.to_html(post.body))
          end
          CRYSTAL
      end

      it "takes the helper names from the configuration" do
        rule = UnsanitizedMarkdown.from_yaml("RawHelpers: [unsafe_html]")
        expect_issue rule, <<-CRYSTAL, msg: field
          def content
            unsafe_html Markd.to_html(post.body)
                      # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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

      it "does not take a setter on another value or one that turns the option off" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          def render_body(text)
            options = Markd::Options.new
            other.safe = true
            options.safe = false
            Markd.to_html(text, options)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores safe options held in a constant of the same file with a constant flag" do
        expect_no_issues medium, <<-CRYSTAL
          module Notes
            SAFE_FLAG = true
            OPTIONS   = Markd::Options.new(safe: SAFE_FLAG)

            def self.render(env)
              Markd.to_html(env.params.body["text"], OPTIONS)
            end
          end
          CRYSTAL
      end

      it "flags options of another type" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          def render_body(text)
            Markd.to_html(text, Other::Options.new(safe: true))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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
      it "ignores a result passed to the output of a Sanitize policy" do
        expect_no_issues medium, <<-CRYSTAL
          def render_body(env)
            Sanitize::Policy::HTMLSanitizer.common.process(Markd.to_html(env.params.body["text"]))
          end
          CRYSTAL
      end

      it "ignores a result passed to a policy held by a local" do
        expect_no_issues medium, <<-CRYSTAL
          def render_body(env)
            policy = Sanitize::Policy::HTMLSanitizer.common
            policy.process(Markd.to_html(env.params.body["text"]))
          end
          CRYSTAL
      end

      it "ignores a result passed to a policy held by a constant" do
        expect_no_issues medium, <<-CRYSTAL
          POLICY = Sanitize::Policy::HTMLSanitizer.common

          def render_body(env)
            POLICY.process(Markd.to_html(env.params.body["text"]))
          end
          CRYSTAL
      end

      it "ignores a result passed to a policy held by an instance variable of the file" do
        expect_no_issues medium, <<-CRYSTAL
          class Notes
            def initialize
              @policy = Sanitize::Policy::HTMLSanitizer.common
            end

            def render_body(env)
              @policy.process(Markd.to_html(env.params.body["text"]))
            end
          end
          CRYSTAL
      end

      it "ignores a result that a local variable passes to a policy" do
        expect_no_issues medium, <<-CRYSTAL
          POLICY = Sanitize::Policy::HTMLSanitizer.common

          def render_body(env)
            html = Markd.to_html(env.params.body["text"])
            POLICY.process(html)
          end
          CRYSTAL
      end

      it "flags a result passed to process of an unknown value one level lower" do
        code = <<-CRYSTAL
          def render_body(env, policy)
            policy.process(Markd.to_html(env.params.body["text"]))
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
        expect_issue medium, code, msg: processed
        expect_no_issues subject, code.lines.reject(&.includes?("error:")).join("\n")
      end

      it "flags a result passed to process of a policy from another file one level lower" do
        expect_issue medium, <<-CRYSTAL, msg: processed
          def render_body(env)
            html = Markd.to_html(env.params.body["text"])
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            POLICY.process(html)
          end
          CRYSTAL
      end

      it "accepts process of a value that ExtraSanitizers names" do
        rule = UnsanitizedMarkdown.from_yaml("MinConfidence: Low\nExtraSanitizers: [POLICY.process]")
        expect_no_issues rule, <<-CRYSTAL
          def render_body(env)
            POLICY.process(Markd.to_html(env.params.body["text"]))
          end
          CRYSTAL
      end

      it "flags another source that goes through process of an unknown value at low confidence" do
        code = <<-CRYSTAL
          def render_body(text, policy)
            policy.process(Markd.to_html(text))
                         # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
        expect_issue low, code, msg: processed
        expect_no_issues medium, code.lines.reject(&.includes?("error:")).join("\n")
      end

      it "ignores escaped output" do
        expect_no_issues medium, <<-CRYSTAL
          def render_body(env)
            HTML.escape(Markd.to_html(env.params.body["text"]))
          end
          CRYSTAL
      end

      it "ignores a result that a local variable passes to an escape" do
        expect_no_issues medium, <<-CRYSTAL
          def render_body(env)
            html = Markd.to_html(env.params.body["text"])
            HTML.escape(html)
          end
          CRYSTAL
      end

      it "does not use a sanitize helper by default" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def render_body(env)
            sanitize(Markd.to_html(env.params.body["text"]))
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a result that another variable passes to a sanitizer" do
        rule = UnsanitizedMarkdown.from_yaml("MinConfidence: Medium\nExtraSanitizers: [sanitize]")
        expect_issue rule, <<-CRYSTAL, msg: soft
          def render_body(text, other)
            html = Markd.to_html(text)
                 # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
            sanitize(other)
            html
          end
          CRYSTAL
      end

      it "accepts a configured sanitizer" do
        rule = UnsanitizedMarkdown.from_yaml("MinConfidence: Medium\nExtraSanitizers: [Clean.html]")
        expect_no_issues rule, <<-CRYSTAL
          def render_body(text)
            Clean.html(Markd.to_html(text))
          end
          CRYSTAL
      end

      it "accepts a configured sanitizer called on the result" do
        rule = UnsanitizedMarkdown.from_yaml("MinConfidence: Medium\nExtraSanitizers: [sanitize_html]")
        expect_no_issues rule, <<-CRYSTAL
          def render_body(text)
            html = Markd.to_html(text)
            html.sanitize_html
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

      it "ignores a method called on a constant that the file sets to a literal" do
        expect_no_issues medium, <<-CRYSTAL
          ABOUT = "# About"
          html = Markd.to_html(ABOUT.strip)
          CRYSTAL
      end

      it "flags a value that a class method returns" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          html = Markd.to_html(Note.first.content)
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports a file read at low confidence" do
        expect_no_issues medium, <<-CRYSTAL
          html = Markd.to_html(File.read("docs/about.md"))
          CRYSTAL
        expect_issue low, <<-CRYSTAL, msg: file_msg
          html = Markd.to_html(File.read("docs/about.md"))
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          page = Markd.to_html(ARGF.gets_to_end)
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not treat read_file as a file read" do
        expect_issue medium, <<-CRYSTAL, msg: soft
          html = Markd.to_html(read_file("docs/about.md"))
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a file read with a path from request data" do
        expect_issue subject, <<-CRYSTAL, msg: high
          html = Markd.to_html(File.read(params["page"]))
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not cover the parser and renderer pair" do
        expect_no_issues low, <<-CRYSTAL
          document = Markd::Parser.parse(params["body"], Markd::Options.new)
          html = Markd::HTMLRenderer.new(Markd::Options.new).render(document)
          CRYSTAL
      end

      it "ignores a build time file read" do
        expect_no_issues medium, <<-CRYSTAL
          html = Markd.to_html({{ read_file("docs/about.md") }})
          CRYSTAL
      end

      it "reports a variable that holds a file read at low confidence" do
        expect_no_issues medium, <<-CRYSTAL
          def page
            text = File.read("docs/about.md")
            Markd.to_html(text)
          end
          CRYSTAL
        expect_issue low, <<-CRYSTAL, msg: file_msg
          def page
            text = File.read("docs/about.md")
            Markd.to_html(text)
          # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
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

    describe "request data under a parameters name" do
      it "reports the accessor of the framework without receiver" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def render_body
            Markd.to_html(params["body"])
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not report an argument called params at the default level" do
        expect_no_issues subject, <<-CRYSTAL
          def render_body(params)
            Markd.to_html(params["body"])
          end
          CRYSTAL
      end

      it "reports an argument called params one level lower" do
        expect_issue medium, <<-CRYSTAL, msg: may
          def render_body(params)
            Markd.to_html(params["body"])
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end
  end
end
