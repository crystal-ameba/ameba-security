require "../../../spec_helper"

module Ameba::Rule::Security
  describe OpenRedirect do
    high = OpenRedirect::MSG_HIGH
    medium_msg = OpenRedirect::MSG_MEDIUM
    low_msg = OpenRedirect::MSG_CHECKED
    indirect_msg = OpenRedirect::MSG_INDIRECT
    subject = OpenRedirect.new
    medium = OpenRedirect.from_yaml("MinConfidence: Medium")
    low = OpenRedirect.from_yaml("MinConfidence: Low")
    extra_sinks = OpenRedirect.from_yaml("ExtraSinks: [go_to, Nav.jump]")
    extra_sources = OpenRedirect.from_yaml("ExtraSources: [current_params]")
    sanitizers = OpenRedirect.from_yaml("ExtraSanitizers: [local_only]")

    describe "redirect calls" do
      it "flags a query parameter" do
        expect_issue subject, <<-CRYSTAL, msg: high
          env.redirect(env.params.query["next"])
                     # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags redirect_to without a receiver" do
        expect_issue subject, <<-CRYSTAL, msg: high
          redirect_to params["return_to"]
                    # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a named target" do
        expect_issue subject, <<-CRYSTAL, msg: high
          redirect to: params["url"]
                     # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the location and url names" do
        expect_issue subject, <<-CRYSTAL, msg: high
          redirect url: params["url"], status: 302
                      # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a value that passes through a local" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def show(env)
            target = env.params.query["next"]
            env.redirect(target)
                       # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a value that passes through several locals and choices" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def show(env)
            raw = env.params.query["next"]?
            back = raw.try(&.strip)
            path = back.presence || session["back"]? || "/"
            target = signed_in? ? path : "/"
            env.redirect(target)
                       # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a value that is read through a getter of the class" do
        expect_issue subject, <<-CRYSTAL, msg: high
          class Login
            getter back : String?

            def call(context)
              @back = context.request.query_params["back"]?
              context.response.redirect(back || "/")
                                      # ^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a body value" do
        expect_issue subject, <<-CRYSTAL, msg: high
          env.redirect(env.params.body["back"])
                     # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a routed string parameter" do
        expect_issue subject, <<-CRYSTAL, msg: high
          class Login
            @[AC::Route::GET("/login")]
            def show(next_url : String)
              redirect(next_url)
                     # ^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "allows a routed parameter with another type" do
        expect_no_issues subject, <<-CRYSTAL
          class Login
            @[AC::Route::GET("/login")]
            def show(id : Int64)
              redirect(id)
            end
          end
          CRYSTAL
      end

      it "flags a slash followed by a value" do
        expect_issue subject, <<-'CRYSTAL', msg: high
          env.redirect("/#{params["path"]}")
                     # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a prefix that starts with two slashes" do
        expect_issue subject, <<-'CRYSTAL', msg: high
          env.redirect("//#{params["host"]}")
                     # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a literal target" do
        expect_no_issues subject, <<-CRYSTAL
          env.redirect("/login")
          CRYSTAL
      end

      it "allows a route helper without request data" do
        expect_no_issues subject, <<-CRYSTAL
          env.redirect(Users::Show.path(user.id))
          CRYSTAL
      end

      it "allows a target without request data" do
        expect_no_issues subject, <<-CRYSTAL
          env.redirect(session_return_path)
          CRYSTAL
      end
    end

    describe "local paths" do
      it "allows an interpolation that starts with a path" do
        expect_no_issues subject, <<-'CRYSTAL'
          env.redirect("/users/#{params["id"]}")
          CRYSTAL
      end

      it "allows a concatenation that starts with a path" do
        expect_no_issues subject, <<-CRYSTAL
          env.redirect("/users/" + params["id"])
          CRYSTAL
      end

      it "allows a local that holds a path" do
        expect_no_issues subject, <<-'CRYSTAL'
          def show(env)
            target = "/users/#{env.params.query["id"]}"
            env.redirect(target)
          end
          CRYSTAL
      end

      it "flags a prefix with a backslash" do
        expect_issue subject, <<-'CRYSTAL', msg: high
          env.redirect("/\\#{params["host"]}")
                     # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "values that cannot change the host" do
      it "allows request data after a fixed host" do
        expect_no_issues subject, <<-'CRYSTAL'
          env.redirect("https://#{BASE_HOST}/items?#{env.params.query}")
          env.redirect("#{base_url}/items/#{params["id"]}")
          CRYSTAL
      end

      it "flags request data in place of the host" do
        expect_issue subject, <<-'CRYSTAL', msg: high
          env.redirect("https://#{params["host"]}/items")
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows request data appended to a local path" do
        expect_no_issues subject, <<-'CRYSTAL'
          def show(env)
            url = "/items?id=#{id}"
            url += "&#{env.params.query}"
            env.redirect(url)
          end
          CRYSTAL
      end

      it "flags request data appended to a value that does not fix the host" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def show(env)
            url = "https://example.com"
            url += env.params.query["next"]
            env.redirect(url)
                       # ^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows a query string appended to a value that starts empty" do
        expect_no_issues subject, <<-'CRYSTAL'
          def show(env)
            url = ""
            url = "/lists/#{id}" if list
            url += "?#{env.params.query}"
            env.redirect(url)
          end
          CRYSTAL
      end

      it "allows a target that is only a query string or a fragment" do
        expect_no_issues subject, <<-'CRYSTAL'
          env.redirect("?#{env.params.query}")
          env.redirect("##{env.params.query["section"]}")
          CRYSTAL
      end

      it "does not join an append with a value that is assigned after it" do
        expect_no_issues subject, <<-'CRYSTAL'
          def show(env)
            url = "/items?id=#{id}"
            url += "&#{env.params.query}"
            return env.redirect(url) if short
            url = mirror.address
            env.redirect(url)
          end
          CRYSTAL
      end

      it "flags request data appended to a value that starts with a lone slash" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def show(env)
            url = "/"
            url += env.params.query["next"]
            env.redirect(url)
                       # ^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags request data appended to a parameter of unknown content" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def show(env, url)
            url += env.params.query["next"]
            env.redirect(url)
                       # ^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows a value that continues the query of an unknown target" do
        expect_no_issues low, <<-'CRYSTAL'
          def share(env, url)
            url += "&label=#{env.params.query["label"]}"
            env.redirect(url)
          end

          env.redirect("#{target}&title=#{params["title"]}")
          env.redirect(target + "&title=" + params["title"])
          env.redirect("https://#{SEARCH_PAGE}&title=#{params["title"]}")
          CRYSTAL
      end

      it "allows a fixed host after an unknown scheme" do
        expect_no_issues low, <<-'CRYSTAL'
          env.redirect("#{scheme}://#{BASE_HOST}/items/#{params["id"]}")
          env.redirect("http#{suffix}://example.com/items/#{params["id"]}")
          CRYSTAL
      end

      it "flags an ampersand after a literal host" do
        expect_issue subject, <<-'CRYSTAL', msg: high
          env.redirect("https://example.com&title=#{params["title"]}")
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          env.redirect("#{scheme}://example.com&title=#{params["title"]}")
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          env.redirect("https://#{subdomain}.example.com&title=#{params["title"]}")
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data directly after an unknown value" do
        expect_issue subject, <<-'CRYSTAL', msg: high
          env.redirect("#{target}#{params["title"]}")
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data in front of an ampersand" do
        expect_issue subject, <<-'CRYSTAL', msg: high
          env.redirect("https://#{params["host"]}&page=1")
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          env.redirect("#{params["next"]}&page=1")
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a request value that is continued with an ampersand" do
        expect_issue subject, <<-'CRYSTAL', msg: high
          def show(env)
            url = env.params.query["next"]
            url += "&title=#{env.params.query["title"]}"
            env.redirect(url)
                       # ^^^ error: %{msg}
          end

          @[AC::Route::GET("/go")]
          def go(target : String)
            target += "&page=1"
            redirect target
                   # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a route parameter that only gets a fixed suffix" do
        expect_issue subject, <<-CRYSTAL, msg: high
          @[AC::Route::GET("/go")]
          def go(target : String)
            target += "?from=app"
            redirect target
                   # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a route parameter that is reassigned from itself" do
        expect_issue subject, <<-CRYSTAL, msg: high
          @[AC::Route::GET("/go")]
          def go(target : String)
            target = target.strip
            redirect target
                   # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "takes a conditional assignment as a full value" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def show(env)
            url = "/home"
            url ||= env.params.query["next"]
            env.redirect(url)
                       # ^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a local with a request value on one branch" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def show(env)
            url = "/"
            url = env.params.query["next"] if env.params.query["next"]?
            env.redirect(url)
                       # ^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports the request path and host at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          env.redirect(env.request.resource)
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          env.redirect(env.request.resource)
                     # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          def call(context : HTTP::Server::Context)
            uri = context.request.uri.dup
            uri.path = normalized
            context.response.redirect uri
                                    # ^^^ error: %{msg}
          end
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          env.redirect(env.request.path + "/")
                     # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          env.redirect(env.request.headers["X-Forwarded-Host"])
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "lowers a request path with a check" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          def show(env)
            path = env.request.path
            return unless path.starts_with?("/")
            env.redirect(path)
                       # ^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers a request path again after a double slash check" do
        expect_no_issues medium, <<-CRYSTAL
          def show(env)
            path = env.request.path
            return if path.starts_with?("//")
            env.redirect(path)
          end
          CRYSTAL

        expect_issue low, <<-CRYSTAL, msg: low_msg
          def show(env)
            path = env.request.path
            return if path.starts_with?("//")
            env.redirect(path)
                       # ^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows route helpers" do
        expect_no_issues subject, <<-CRYSTAL
          redirect to: Show.with(params["id"])
          redirect to: Users::Show.path(params["id"])
          redirect to: show_path(user.id)
          redirect to: user_url(id: user.id)
          CRYSTAL
      end

      it "reports a route-like helper that gets request data at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          redirect to: show_path(params["id"])
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: indirect_msg
          redirect to: repository.show_path(params["id"])
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          redirect to: show_path(params["id"])
                     # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports an unknown helper around request data at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: indirect_msg
          redirect_to clean(params["next"])
                    # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports a value placed into a template at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          env.redirect(TEMPLATE.gsub("{target}", params["target"]))
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: indirect_msg
          env.redirect(TEMPLATE.gsub("{target}", params["target"]))
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "still follows request data that is the receiver of a replacement" do
        expect_issue subject, <<-CRYSTAL, msg: high
          env.redirect(params["next"].gsub(" ", "+"))
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports a value that an application class builds at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          env.redirect(Archive.link_for(params["id"]))
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: indirect_msg
          env.redirect(Archive.link_for(params["id"]))
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a parsed address" do
        expect_issue subject, <<-CRYSTAL, msg: high
          env.redirect(URI.parse(params["next"]).to_s)
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports a value that an application class builds inside begin at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: indirect_msg
          def show(env)
            link = begin
              Archive.link_for(params["id"])
            rescue
              raise "missing"
            end
            env.redirect(link)
                       # ^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows a value read from a database lookup" do
        expect_no_issues subject, <<-CRYSTAL
          def show(env)
            url = DB.scalar("SELECT url FROM links WHERE slug = ?", env.params.url["slug"])
            env.response.headers.add("Location", url)
          end
          CRYSTAL
      end
    end

    describe "redirect receivers" do
      it "flags a response, a context and a typed response" do
        expect_issue subject, <<-CRYSTAL, msg: high
          response.redirect(params["next"])
                          # ^^^^^^^^^^^^^^ error: %{msg}
          context.response.redirect(params["next"])
                                  # ^^^^^^^^^^^^^^ error: %{msg}
          self.redirect_to(params["next"])
                         # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a context found by its position in a route" do
        expect_issue subject, <<-CRYSTAL, msg: high
          get "/go" do |ctx|
            ctx.redirect(params["next"])
                       # ^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a response found by its declared type" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def go(res : HTTP::Server::Response)
            res.redirect(params["next"])
                       # ^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a redirect response of Athena" do
        expect_issue subject, <<-CRYSTAL, msg: high
          AHTTP::RedirectResponse.new(params["next"])
                                    # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a redirect on another object" do
        expect_no_issues subject, <<-CRYSTAL
          Stats.redirect(params["code"])
          counter.redirect(params["code"])
          Other::RedirectResponse.new(params["code"])
          CRYSTAL
      end
    end

    describe "location header" do
      it "flags a header assignment" do
        expect_issue subject, <<-CRYSTAL, msg: high
          response.headers["Location"] = params["return_to"]
                                       # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "compares the header name without case" do
        expect_issue subject, <<-CRYSTAL, msg: high
          env.response.headers["location"] = params["return_to"]
                                           # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags headers.add" do
        expect_issue subject, <<-CRYSTAL, msg: high
          response.headers.add("LOCATION", params["return_to"])
                                         # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags merge! with a literal" do
        expect_issue subject, <<-CRYSTAL, msg: high
          response.headers.merge!({"Location" => params["return_to"]})
                                               # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a write through a local that holds the headers" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def show(env)
            headers = env.response.headers
            headers["Location"] = env.params.query["next"]
                                # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores the headers of another object" do
        expect_no_issues subject, <<-CRYSTAL
          client.headers["Location"] = params["return_to"]
          CRYSTAL
      end

      it "allows other headers" do
        expect_no_issues subject, <<-CRYSTAL
          response.headers["X-Next"] = params["return_to"]
          response.headers.add("X-Next", params["return_to"])
          CRYSTAL
      end

      it "allows a literal location" do
        expect_no_issues subject, <<-CRYSTAL
          response.headers["Location"] = "/home"
          CRYSTAL
      end
    end

    describe "request headers" do
      it "reports a referer target at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          env.redirect(env.request.headers["Referer"])
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          env.redirect(env.request.headers["Referer"])
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports an origin read through a local" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          def back(env)
            origin = env.request.headers["origin"]?
            env.redirect(origin || "/")
                       # ^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports a referer given to a header" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          response.headers["Location"] = request.headers["Referer"]
                                       # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports any other request header at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          env.redirect(env.request.headers["X-Next"])
          env.redirect(env.request.headers.get("X-Next").first)
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          env.redirect(env.request.headers["X-Next"])
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          env.redirect(env.request.headers.get("X-Next").first)
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "keeps a cookie value at high confidence" do
        expect_issue subject, <<-CRYSTAL, msg: high
          env.redirect(env.request.cookies["next"].value)
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "checked values" do
      it "lowers the level by one step after a starts_with? check" do
        expect_no_issues subject, <<-CRYSTAL
          def show(env)
            target = env.params.query["next"]
            return unless target.starts_with?("/")
            env.redirect(target)
          end
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: low_msg
          def show(env)
            target = env.params.query["next"]
            return unless target.starts_with?("/")
            env.redirect(target)
                       # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers the level by one step after a host check" do
        expect_issue medium, <<-CRYSTAL, msg: low_msg
          def show(env)
            target = env.params.query["next"]
            return unless URI.parse(target).host == "example.com"
            env.redirect(target)
                       # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers the level by one step after an allow-list check" do
        expect_issue medium, <<-CRYSTAL, msg: low_msg
          def show(env)
            host = URI.parse(env.params.query["next"]).host
            return unless ALLOWED.includes?(host)
            env.redirect(env.params.query["next"])
                       # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers the level by one step after an equality check" do
        expect_issue medium, <<-CRYSTAL, msg: low_msg
          def show(env)
            target = env.params.query["next"]
            return unless target == "/home"
            env.redirect(target)
                       # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers the level by one step after in? and match checks" do
        expect_issue medium, <<-'CRYSTAL', msg: low_msg
          def show(env)
            target = env.params.query["next"]
            return unless target.in?(PAGES) || target =~ /\A\/\w+\z/
            env.redirect(target)
                       # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers a checked referer to low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          def back(env)
            referer = env.request.headers["Referer"]
            return unless referer.starts_with?("/")
            env.redirect(referer)
                       # ^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "counts a check on the value that the target is derived from" do
        expect_no_issues subject, <<-CRYSTAL
          def show(env)
            target = env.params.body["next"]
            return unless ALLOWED.includes?(target)
            target = URI.parse(target)
            env.redirect(target.to_s)
          end
          CRYSTAL
      end

      it "ignores a check that comes after the redirect" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def show(env)
            target = env.params.query["next"]
            env.redirect(target)
                       # ^^^^^^ error: %{msg}
            target.starts_with?("/")
          end
          CRYSTAL
      end

      it "counts a check written as a trailing condition" do
        expect_no_issues subject, <<-CRYSTAL
          def show(env)
            target = env.params.query["next"]
            env.redirect(target) if target.starts_with?("/")
          end
          CRYSTAL
      end

      it "lowers a target that is chosen by a check inside the call" do
        expect_no_issues subject, <<-CRYSTAL
          def show(env)
            target = env.params.query["next"]
            env.redirect(target.starts_with?("/") && !target.starts_with?("//") ? target : "/")
          end

          def move(env)
            target = env.params.query["next"]
            env.redirect(signed_in? && ALLOWED.includes?(target) ? target : "/")
          end

          def open(env)
            target = env.params.query["next"]
            env.redirect(LOCAL_PATH.matches?(target) ? target : "/")
          end

          def back(env)
            target = env.params.query["next"]
            env.redirect(target.starts_with?("/") ? target : HOME)
          end

          def leave(env)
            target = env.params.query["next"]
            env.redirect(ALLOWED.includes?(target) ? target : ::Settings::HOME)
          end
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: low_msg
          def show(env)
            target = env.params.query["next"]
            env.redirect(target.starts_with?("/") && !target.starts_with?("//") ? target : "/")
                       # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end

          def back(env)
            target = env.params.query["next"]
            env.redirect(target.starts_with?("/") ? target : HOME)
                       # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      {
        "the other branch"          => %q(target == "" ? "/" : target),
        "a negated check"           => %q(!target.in?("", "/login") ? target : "/"),
        "a negated match"           => %q(target !~ /login/ ? target : "/"),
        "a match before a constant" => %q(target !~ /login/ ? target : HOME),
        "a constant for the match"  => %q(target == "" ? HOME : target),
        "both branches"             => %q(target.starts_with?("/") ? target : target.strip),
        "a longer text"             => %q(target.starts_with?("/") ? "#{target}?ok=1" : "/"),
        "a fallback from a call"    => %q(target.starts_with?("/") ? target : fallback),
        "a fallback from a setting" => %q(target.starts_with?("/") ? target : Settings.home),
        "one of two conditions"     => %q(admin? || target.starts_with?("/") ? target : "/"),
        "a choice in a longer text" => %q("#{target.starts_with?("/") ? target : "/"}?ok=1"),
        "a check on another value"  => %q(other.starts_with?("/") ? target : "/"),
      }.each do |form, arguments|
        it "keeps #{form} inside the call at high confidence" do
          expect_issue subject, <<-CRYSTAL, target: arguments, msg: high
            def show(env)
              target = env.params.query["next"]
              env.redirect(%{target})
                         # ^{target} error: %{msg}
            end
            CRYSTAL
        end
      end

      it "ignores a check on another value" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def show(env)
            return unless env.params.query["other"].starts_with?("/")
            env.redirect(env.params.query["next"])
                       # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores a check in another method" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def valid?(env)
            env.params.query["next"].starts_with?("/")
          end

          def show(env)
            env.redirect(env.params.query["next"])
                       # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "configuration" do
      it "flags extra sinks" do
        expect_issue extra_sinks, <<-CRYSTAL, msg: high
          go_to(params["next"])
              # ^^^^^^^^^^^^^^ error: %{msg}
          Nav.jump(params["next"])
                 # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "ignores extra sinks by default" do
        expect_no_issues subject, <<-CRYSTAL
          go_to(params["next"])
          CRYSTAL
      end

      it "flags extra sources" do
        expect_issue extra_sources, <<-CRYSTAL, msg: high
          redirect_to current_params["next"]
                    # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows values that pass through a sanitizer" do
        expect_no_issues sanitizers, <<-CRYSTAL
          env.redirect(env.params.query["next"].local_only)
          CRYSTAL
      end

      it "flags the same code without the sanitizer configured" do
        expect_issue subject, <<-CRYSTAL, msg: high
          env.redirect(env.params.query["next"].local_only)
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "skipped code" do
      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/thing_spec.cr"
          env.redirect(env.params.query["next"])
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro redirect_back
            env.redirect(env.params.query["next"])
          end
          CRYSTAL
      end
    end

    describe "request data under a parameters name" do
      it "reports the accessor of the framework without receiver" do
        expect_issue subject, <<-CRYSTAL, msg: high
          def go
            redirect_to params["return_to"]
                      # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not report an argument called params at the default level" do
        expect_no_issues subject, <<-CRYSTAL
          def go(params)
            redirect_to params["return_to"]
          end
          CRYSTAL
      end

      it "reports an argument called params one level lower" do
        expect_issue medium, <<-CRYSTAL, msg: indirect_msg
          def go(params)
            redirect_to params["return_to"]
                      # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end
  end
end
