require "../../../spec_helper"

module Ameba::Rule::Security
  describe HtmlStringInterpolation do
    msg = HtmlStringInterpolation::MSG
    request_msg = HtmlStringInterpolation::MSG_REQUEST
    may_msg = HtmlStringInterpolation::MSG_MAY
    script_msg = HtmlStringInterpolation::MSG_SCRIPT
    subject = HtmlStringInterpolation.new
    medium = HtmlStringInterpolation.from_yaml("MinConfidence: Medium")
    low = HtmlStringInterpolation.from_yaml("MinConfidence: Low")
    escaping = HtmlStringInterpolation.from_yaml("{MinConfidence: Low, EscapeHelpers: [clean, Safe.html]}")
    sanitizers = HtmlStringInterpolation.from_yaml("{MinConfidence: Low, ExtraSanitizers: [markup]}")
    route_suffixes = HtmlStringInterpolation.from_yaml("{MinConfidence: Low, RouteHelperSuffixes: [_href]}")
    safe_names = HtmlStringInterpolation.from_yaml("{MinConfidence: Low, SafeNames: [code]}")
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
          @[ARTA::Get("/")]
          def show(name : String)
            "<h1>#{name}</h1>"
                 # ^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not flag a routed parameter with a numeric type" do
        expect_no_issues subject, <<-'CRYSTAL'
          @[ARTA::Get("/")]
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
          puts "<p>#{photo.title}</p>"
          CRYSTAL
      end

      it "flags them with low confidence" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          io << "<p>#{photo.title}</p>"
                    # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a string that is only stored" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          html = "<p>#{photo.title}</p>"
                     # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a string passed as a named argument" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          render html: "<p>#{photo.title}</p>"
                           # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the value of a block" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          rows = photos.map { |photo| "<li>#{photo.title}</li>" }
                                           # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not report low confidence at medium" do
        expect_no_issues medium, <<-'CRYSTAL'
          html = "<p>#{photo.title}</p>"
          CRYSTAL
      end

      it "reports the raw request path, query and method one level below other request data" do
        expect_no_issues subject, <<-'CRYSTAL'
          x = "<a href=\"#{env.request.path}\">#{request.method}</a>"
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', msg: request_msg
          x = "<a href=\"#{env.request.path}\">"
                         # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', msg: request_msg
          x = "<li>#{request.resource}</li>"
                   # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', msg: request_msg
          x = "<li>#{request.method}</li>"
                   # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a local that holds a request parameter after the raw path" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          link = "#{request.path}?q=#{params["q"]}"
          a = "<a href='#{link}'>"
                        # ^^^^ error: %{msg}
          item = "#{request.path}#{request.query_params["q"]}"
          b = "<a href='#{item}'>"
                        # ^^^^ error: %{msg}
          page = "#{request.path}?#{request.query_params}&x=#{params["x"]}"
          c = "<a href='#{page}'>"
                        # ^^^^ error: %{msg}
          text = request.path + params["q"]
          d = "<p>#{text}</p>"
                  # ^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports a local that holds the raw path without a request parameter one level lower" do
        expect_no_issues subject, <<-'CRYSTAL'
          link = "#{request.path}?#{request.query}"
          a = "<a href='#{link}'>"
          page = "#{request.path}?#{request.query_params}"
          b = "<a href='#{page}'>"
          item = "#{request.path}?q=#{HTML.escape(params["q"])}"
          c = "<a href='#{item}'>"
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', msg: request_msg
          page = "#{request.path}?#{request.query_params}"
          a = "<a href='#{page}'>"
                        # ^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a whole parameter set of the context because it prints encoded" do
        expect_no_issues low, <<-'CRYSTAL'
          a = "<a href='/items?#{env.params.query}'>"
          args = env.request.query_params.dup
          args.delete_all("page")
          b = "<a href='/items?#{args}'>"
          c = "<p>#{args.to_s}</p>"
          CRYSTAL
      end

      it "flags the names and values of a parameter set" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          args = env.params.query.dup
          a = "<a href='#{args["next"]}'>"
                        # ^^^^^^^^^^^^ error: %{msg}
          b = args.map { |name, value| "<input name='#{name}'>" }
                                                     # ^^^^ error: %{msg}
          c = "<p>#{args.to_h}</p>"
                  # ^^^^^^^^^ error: %{msg}
          d = "<p>#{URI.decode_www_form(args.to_s)}</p>"
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports the Host and User-Agent headers one level below other request data" do
        expect_no_issues subject, <<-'CRYSTAL'
          ua = env.request.headers["User-Agent"]? || "none"
          x = "<p>#{ua}</p>"
          HTTP::Server.new do |context|
            context.response.print "<li>#{context.request.headers["Host"]}</li>"
          end
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', msg: request_msg
          ua = env.request.headers["User-Agent"]? || "none"
          x = "<p>#{ua}</p>"
                  # ^^ error: %{msg}
          HTTP::Server.new do |context|
            context.response.print "<li>#{context.request.headers["Host"]}</li>"
                                        # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a header of a stored request, other headers and other request data next to a Host header" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          rows = requests.map { |request| "<li>#{request.headers["User-Agent"]}</li>" }
                                               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          x = "<li>#{env.request.headers["Referer"]}</li>"
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          url = "https://#{request.headers["Host"]}/items/#{params["slug"]}"
          y = "<a href='#{url}'>link</a>"
                        # ^^^ error: %{msg}
          CRYSTAL
      end

      it "reports an unescaped header rather than an escaped value before it in a script block" do
        expect_issue medium, <<-'CRYSTAL', msg: request_msg
          x = "<script>track('#{HTML.escape(params["q"])}', '#{request.headers["User-Agent"]}')</script>"
                                                             # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports request data that went through a method of the project one level lower" do
        expect_no_issues subject, <<-'CRYSTAL'
          x = "<p>#{normalize(params["name"])}</p>"
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', msg: may_msg
          x = "<p>#{normalize(params["name"])}</p>"
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not trust a path or url member of an object" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<img src=\"#{user.avatar_url}\">"
                          # ^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not trust a value that returns the stored value or nil" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<p>#{notes["body"]?}</p>"
                  # ^^^^^^^^^^^^^^ error: %{msg}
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
          x = "<li>" + photo.title + "</li>"
                     # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports a longer concatenation once" do
        expect_issue low, <<-CRYSTAL, msg: msg
          x = "<li>" + photo.title + "</li><li>" + photo.author
                     # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the elements of the HTML standard" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<section>#{first}</section>"
                        # ^^^^^ error: %{msg}
          y = "<nav class=\"#{second}\">"
                            # ^^^^^^ error: %{msg}
          z = "<svg viewBox=\"#{third}\">"
                              # ^^^^^ error: %{msg}
          w = "<Article>#{fourth}</Article>"
                        # ^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a custom element" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<my-card title=\"#{title}\">"
                                # ^^^^^ error: %{msg}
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

      it "does not treat a code span in a string as a special case" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "Use `<form action=#{target}>`"
                                 # ^^^^^^ error: %{msg}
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
          x = "<p class=\"a\">#{LIMIT} #{photo.views.to_i} #{items.size} #{"b"}</p>"
          CRYSTAL
      end

      it "allows escaped values" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<p>#{HTML.escape(photo.title)}</p>"
          y = "<p>#{::HTML.escape(params["name"])}</p>"
          CRYSTAL
      end

      it "allows a local that holds an escaped value" do
        expect_no_issues low, <<-'CRYSTAL'
          title = HTML.escape(photo.title)
          x = "<p>#{title}</p>"
          CRYSTAL
      end

      it "allows an escaped value converted to a string" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<p>#{HTML.escape(photo.title).to_s}</p>"
          CRYSTAL
      end

      it "allows a local that holds a value escaped in each branch" do
        expect_no_issues low, <<-'CRYSTAL'
          title = photo.title ? HTML.escape(photo.title) : "none"
          x = "<p>#{title}</p>"
          CRYSTAL
      end

      it "flags a local that is escaped in one branch only" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          title = photo.title ? HTML.escape(photo.title) : photo.author
          x = "<p>#{title}</p>"
                  # ^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows configured escape helpers" do
        expect_no_issues escaping, <<-'CRYSTAL'
          x = "<p>#{clean(photo.title)}</p>"
          y = "<p>#{Safe.html(photo.title)}</p>"
          CRYSTAL
      end

      it "allows the built-in escape method name on any receiver" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<p>#{Util.escape_html(photo.title)}</p>"
          y = "<p>#{escape_html(photo.title)}</p>"
          CRYSTAL
      end

      it "allows an escaped value after a string transformation" do
        expect_no_issues low, <<-'CRYSTAL'
          title = HTML.escape(photo.title).gsub("a", "b")
          x = "<p>#{title}</p>"
          CRYSTAL
      end

      it "allows the default helpers" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<p>#{h(photo.title)}</p>"
          y = "<div>#{render("card")}</div>"
          z = "<a href=\"#{photo_url(photo)}\">link</a>"
          CRYSTAL
      end

      it "allows sanitizers that are configured" do
        expect_no_issues sanitizers, <<-'CRYSTAL'
          x = "<div>#{markup(photo)}</div>"
          CRYSTAL
      end

      it "allows numeric names" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<li id=\"#{photo.id}\" data-n=\"#{index}\"><a href=\"/c/#{profile_id}\">"
          CRYSTAL
      end

      it "allows predicates" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<input checked=\"#{photo.saved?}\">"
          CRYSTAL
      end

      it "gives json the level of the value it is called on" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<div data-info='#{LIMIT.to_json}'>"
          CRYSTAL
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<div data-info='#{info.to_json}'>"
                               # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          x = "<div data-info='#{params["q"].to_json}'>"
                               # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a pass-through call with constant arguments" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<p>#{escape_html(photo.title).sub("a", "b")}</p>"
          CRYSTAL
      end

      it "flags a pass-through call with a dynamic argument" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<p>#{HTML.escape(photo.title).sub("a", other)}</p>"
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not trust a sanitize helper by default" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<p>#{sanitize(photo.title)}</p>"
                  # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows the output of a Sanitize policy" do
        expect_no_issues low, <<-'CRYSTAL'
          POLICY = Sanitize::Policy::HTMLSanitizer.common
          x = "<p>#{POLICY.process(photo.title)}</p>"
          CRYSTAL
      end

      it "does not trust process on another object" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = "<p>#{queue.process(photo.title)}</p>"
                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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
          x = "<p>#{clean(photo.title)}</p>"
                  # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not trust request data wrapped in a configured escape helper" do
        expect_no_issues escaping, <<-'CRYSTAL'
          x = "<p>#{clean(params["name"])}</p>"
          CRYSTAL
      end
    end

    describe "string composition" do
      it "follows the format operator" do
        expect_issue subject, <<-CRYSTAL, msg: request_msg
          x = "<p>%s</p>" % params["name"]
                          # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_issue subject, <<-CRYSTAL, msg: request_msg
          y = "<a href='%s'>" % [params["url"]]
                               # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "follows sprintf" do
        expect_issue subject, <<-CRYSTAL, msg: request_msg
          x = sprintf("<p>%s</p>", params["name"])
                                 # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "follows join on an array literal" do
        expect_issue subject, <<-CRYSTAL, msg: request_msg
          x = ["<p>", params["name"], "</p>"].join
                    # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows escaped values in the format operator" do
        expect_no_issues low, <<-CRYSTAL
          x = "<p>%s</p>" % HTML.escape(params["name"])
          CRYSTAL
      end

      it "does not follow append chains and String.build" do
        expect_no_issues low, <<-CRYSTAL
          io << "<p>" << params["name"] << "</p>"
          html = String.build do |str|
            str << "<p>"
            str << params["name"]
          end
          CRYSTAL
      end
    end

    describe "request roots" do
      it "finds a context typed under another name" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          def page(inbound : HTTP::Server::Context)
            "<p>#{inbound.request.query_params["q"]}</p>"
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores a context object of another class" do
        expect_no_issues subject, <<-'CRYSTAL'
          def page(inbound : Fixture)
            "<p>#{inbound.params["q"]}</p>"
          end
          CRYSTAL
      end
    end

    describe "script blocks" do
      it "reports an escaped value one level lower" do
        expect_no_issues subject, <<-'CRYSTAL'
          x = "<script>var q = '#{HTML.escape(params["q"])}';</script>"
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', msg: script_msg
          x = "<script>var q = '#{HTML.escape(params["q"])}';</script>"
                                # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_issue low, <<-'CRYSTAL', msg: script_msg
          x = "<script>var t = '#{HTML.escape(photo.title)}';</script>"
                                # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows an escaped value outside a script block" do
        expect_no_issues low, <<-'CRYSTAL'
          x = "<script>var a = 1;</script><p>#{HTML.escape(photo.title)}</p>"
          CRYSTAL
      end
    end

    describe "properties" do
      it "uses the configured route helper suffixes" do
        expect_no_issues route_suffixes, <<-'CRYSTAL'
          x = "<a href=\"#{users_href}\">"
          CRYSTAL
        expect_issue route_suffixes, <<-'CRYSTAL', msg: msg
          x = "<a href=\"#{users_path}\">"
                         # ^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "uses the configured safe names" do
        expect_no_issues safe_names, <<-'CRYSTAL'
          x = "<p>#{item.code}</p>"
          CRYSTAL
        expect_issue safe_names, <<-'CRYSTAL', msg: msg
          x = "<p>#{item.id}</p>"
                  # ^^^^^^^ error: %{msg}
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

    describe "request data under a parameters name" do
      it "reports the accessor of the framework without receiver" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          def page
            text = "<p>one</p>#{params["name"]}"
                              # ^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not report an argument called params at the default level" do
        expect_no_issues subject, <<-'CRYSTAL'
          def page(params)
            text = "<p>one</p>#{params["name"]}"
          end
          CRYSTAL
      end

      it "reports an argument called params one level lower" do
        expect_issue medium, <<-'CRYSTAL', msg: may_msg
          def page(params)
            text = "<p>one</p>#{params["name"]}"
                              # ^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "request data under a parameters name behind a call" do
      it "reports nothing for a route helper that wraps an argument called params" do
        expect_no_issues low, <<-'CRYSTAL'
          class Page
            def row(params)
              "<a href=\"#{item_path(params["id"])}\">item</a>"
            end
          end
          CRYSTAL
      end
    end

    describe "a member of the parameters that the project declares as a number" do
      files = {"src/settings.cr" => "class Settings\n  property level : Int32\nend"}

      it "is reported, because the type of the parameters is not known" do
        expect_issue with_project(HtmlStringInterpolation.new, files), <<-'CRYSTAL', msg: request_msg
          text = "<p>#{params.level}</p>"
                     # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end
  end
end
