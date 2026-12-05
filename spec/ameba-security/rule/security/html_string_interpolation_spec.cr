require "../../../spec_helper"

module Ameba::Rule::Security
  describe HtmlStringInterpolation do
    msg = HtmlStringInterpolation::MSG
    request_msg = HtmlStringInterpolation::REQUEST_MSG
    subject = HtmlStringInterpolation.new
    medium = HtmlStringInterpolation.from_yaml("MinConfidence: Medium")
    low = HtmlStringInterpolation.from_yaml("MinConfidence: Low")
    escaping = HtmlStringInterpolation.from_yaml("{MinConfidence: Low, EscapeHelpers: [clean, Safe.html]}")
    safe_helpers = HtmlStringInterpolation.from_yaml("{MinConfidence: Low, SafeHelpers: [markup]}")
    sourced = HtmlStringInterpolation.from_yaml("ExtraSources: [current_params]")

    describe "request data" do
      it "flags request data inside an attribute" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          def page(env)
            env.response.print "<a href=\"#{env.params.query["url"]}\">link</a>"
                                          # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags request data after a closing tag" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          text = "<p>one</p>#{params["name"]}"
                            # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data in a concatenation" do
        expect_issue subject, <<-CRYSTAL, msg: request_msg
          html = "<b>" + params["name"] + "</b>"
                       # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data held by a local" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          name = params["name"]
          x = "<td>#{name}</td>"
                   # ^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data in a heredoc" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          x = <<-HTML
            <div class="#{params["class"]}">
                        # ^^^^^^^^^^^^^^^ error: %{msg}
            </div>
            HTML
          CRYSTAL
      end

      it "flags a routed parameter" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          @[Route::Get("/")]
          def show(name : String)
            "<h1>#{name}</h1>"
                 # ^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not flag a routed parameter with a numeric type" do
        expect_no_issues subject, <<-'CRYSTAL'
          @[Route::Get("/")]
          def show(id : Int32)
            "<h1>#{id}</h1>"
          end
          CRYSTAL
      end

      it "flags request data held by a local named like a token" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          token = params["token"]
          x = "<input value='#{token}'>"
                             # ^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data named like an id" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          x = "<p>#{params["id"]}</p>"
                  # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags extra sources" do
        expect_issue sourced, <<-'CRYSTAL', msg: request_msg
          x = "<p>#{current_params}</p>"
                  # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "other values" do
      it "does not flag them by default" do
        expect_no_issues subject, <<-'CRYSTAL'
          puts "<p>#{video.title}</p>"
          CRYSTAL
      end

      it "flags them with low confidence" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          io << "<p>#{video.title}</p>"
                    # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a string that is only stored" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          html = "<p>#{video.title}</p>"
                     # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a string passed as a named argument" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          render html: "<p>#{video.title}</p>"
                           # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the value of a block" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          rows = videos.map { |video| "<li>#{video.title}</li>" }
                                           # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not report low confidence at medium" do
        expect_no_issues medium, <<-'CRYSTAL'
          html = "<p>#{video.title}</p>"
          CRYSTAL
      end

      it "treats the encoded request path and query as other values" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<a href=\"#{env.request.path}\">"
                         # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "treats the request resource as other values" do
        expect_no_issues subject, <<-'CRYSTAL'
          x = "<li>#{env.request.resource}</li>"
          CRYSTAL
      end
    end

    describe "markup detection" do
      it "flags text inside an open tag with attributes" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<div class='#{klass}'>"
                           # ^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a value in an attribute with escaped quotes" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<a href=\"#{url}\">link</a>"
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a piece after an earlier escaped piece" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<a href=\"#{HTML.escape(url)}\">#{title}</a>"
                                               # ^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags concatenated markup" do
        expect_issue low, <<-CRYSTAL, msg: msg
          x = "<li>" + video.title + "</li>"
                     # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports a longer concatenation once" do
        expect_issue low, <<-CRYSTAL, msg: msg
          x = "<li>" + video.title + "</li><li>" + video.author
                     # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag unknown elements" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<info>#{message}</info>"
          y = "<node #{attributes}>"
          CRYSTAL
      end

      it "does not flag text without markup" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "a < b: #{value}"
          y = "#{name} says hello"
          CRYSTAL
      end

      it "does not flag markup inside a code span" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "Use `<form>` and see [the guide](#{guide_path})"
          CRYSTAL
      end

      it "does not flag regular expressions" do
        expect_no_issues low, <<-'CRYSTAL'
          x = /<a href="#{value}">/
          CRYSTAL
      end
    end

    describe "safe values" do
      it "allows constants and numbers" do
        expect_no_issues low, <<-'CRYSTAL'
          LIMIT = 3
          x = "<p class=\"a\">#{LIMIT} #{video.views.to_i} #{items.size} #{"b"}</p>"
          CRYSTAL
      end

      it "allows escaped values" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<p>#{HTML.escape(video.title)}</p>"
          y = "<p>#{::HTML.escape(params["name"])}</p>"
          CRYSTAL
      end

      it "allows a local that holds an escaped value" do
        expect_no_issues low, <<-'CRYSTAL'
          title = HTML.escape(video.title)
          x = "<p>#{title}</p>"
          CRYSTAL
      end

      it "allows an escaped value converted to a string" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<p>#{HTML.escape(video.title).to_s}</p>"
          CRYSTAL
      end

      it "allows a local that holds a value escaped in each branch" do
        expect_no_issues low, <<-'CRYSTAL'
          title = video.title ? HTML.escape(video.title) : "none"
          x = "<p>#{title}</p>"
          CRYSTAL
      end

      it "flags a local that is escaped in one branch only" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          title = video.title ? HTML.escape(video.title) : video.author
          x = "<p>#{title}</p>"
                  # ^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows configured escape helpers" do
        expect_no_issues escaping, <<-'CRYSTAL'
          x = "<p>#{clean(video.title)}</p>"
          y = "<p>#{Safe.html(video.title)}</p>"
          CRYSTAL
      end

      it "allows the built-in escape method name on any receiver" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<p>#{Util.escape_html(video.title)}</p>"
          y = "<p>#{escape_html(video.title)}</p>"
          CRYSTAL
      end

      it "allows an escaped value after a string transformation" do
        expect_no_issues low, <<-'CRYSTAL'
          title = HTML.escape(video.title).gsub("a", "b")
          x = "<p>#{title}</p>"
          CRYSTAL
      end

      it "allows the default helpers" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<p>#{h(video.title)}</p>"
          y = "<div>#{render("card")}</div>"
          z = "<a href=\"#{video_url(video)}\">link</a>"
          CRYSTAL
      end

      it "allows safe helpers that are configured" do
        expect_no_issues safe_helpers, <<-'CRYSTAL'
          x = "<div>#{markup(video)}</div>"
          CRYSTAL
      end

      it "allows numeric names" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<li id=\"#{video.id}\" data-n=\"#{index}\"><a href=\"/c/#{channel_id}\">"
          CRYSTAL
      end

      it "allows predicates" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<input checked=\"#{video.saved?}\">"
          CRYSTAL
      end

      it "allows json outside script blocks only" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<div data-info='#{info.to_json}'>"
          CRYSTAL

        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<script>var info = #{info.to_json};</script>"
                                  # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a pass-through call with constant arguments" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<p>#{escape_html(video.title).sub("a", "b")}</p>"
          CRYSTAL
      end

      it "flags a pass-through call with a dynamic argument" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<p>#{HTML.escape(video.title).sub("a", other)}</p>"
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows tokens" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<input name=\"csrf\" value=\"#{csrf_token}\">"
          y = "<meta content=\"#{token(context)}\">"
          CRYSTAL
      end

      it "does not trust a helper that is not configured" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<p>#{clean(video.title)}</p>"
                  # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not trust request data wrapped in a configured escape helper" do
        expect_no_issues escaping, <<-'CRYSTAL'
          x = "<p>#{clean(params["name"])}</p>"
          CRYSTAL
      end
    end

    describe "skipped code" do
      it "skips spec files" do
        expect_no_issues subject, <<-'CRYSTAL', path: "src/page_spec.cr"
          x = "<p>#{params["name"]}</p>"
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-'CRYSTAL'
          macro page
            {% x = "<p>#{params["name"]}</p>" %}
          end
          CRYSTAL
      end
    end
  end
end
