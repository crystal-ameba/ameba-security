require "../../../spec_helper"

module Ameba::Rule::Security
  describe OpenRedirect do
    high = OpenRedirect::HIGH_MSG
    medium_msg = OpenRedirect::MEDIUM_MSG
    low_msg = OpenRedirect::LOW_MSG
    subject = OpenRedirect.new
    medium = OpenRedirect.from_yaml("MinConfidence: Medium")
    low = OpenRedirect.from_yaml("MinConfidence: Low")
    extra_sinks = OpenRedirect.from_yaml("ExtraSinks: [go_to, Nav.jump]")
    extra_sources = OpenRedirect.from_yaml("ExtraSources: [current_params]")
    safe_helpers = OpenRedirect.from_yaml("SafeHelpers: [local_only]")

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

      it "flags a body value" do
        expect_issue subject, <<-CRYSTAL, msg: high
          env.redirect(env.params.body["back"])
                     # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a routed string parameter" do
        expect_issue subject, <<-CRYSTAL, msg: high
          class Login
            @[Route::GET("/login")]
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
            @[Route::GET("/login")]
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
            url = "/watch?v=#{id}"
            url += "&#{env.params.query}"
            env.redirect(url)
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

      it "allows the request path and host" do
        expect_no_issues subject, <<-CRYSTAL
          env.redirect(env.request.path.sub("a", "b"))
          env.redirect(env.request.resource)
          env.redirect("https://" + env.request.headers["Host"])
          CRYSTAL
      end

      it "allows route helpers" do
        expect_no_issues subject, <<-CRYSTAL
          redirect to: Show.with(params["id"])
          redirect to: Users::Show.path(params["id"])
          redirect to: repository.show_path(params["id"])
          CRYSTAL
      end

      it "allows a value that an application class builds" do
        expect_no_issues subject, <<-CRYSTAL
          env.redirect(Archive.link_for(params["id"]))
          CRYSTAL
      end

      it "flags a parsed address" do
        expect_issue subject, <<-CRYSTAL, msg: high
          env.redirect(URI.parse(params["next"]).to_s)
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a value that an application class builds inside begin" do
        expect_no_issues subject, <<-CRYSTAL
          def show(env)
            link = begin
              Archive.link_for(params["id"])
            rescue
              raise "missing"
            end
            env.redirect(link)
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

      it "reports the referrer spelling" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          redirect_to request.headers["Referrer"]
                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports a referer given to a header" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          response.headers["Location"] = request.headers["Referer"]
                                       # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "treats another request header as request data" do
        expect_issue subject, <<-CRYSTAL, msg: high
          env.redirect(env.request.headers["X-Next"])
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "checked values" do
      it "reports at low confidence after a starts_with? check" do
        expect_no_issues medium, <<-CRYSTAL
          def show(env)
            target = env.params.query["next"]
            return unless target.starts_with?("/")
            env.redirect(target)
          end
          CRYSTAL

        expect_issue low, <<-CRYSTAL, msg: low_msg
          def show(env)
            target = env.params.query["next"]
            return unless target.starts_with?("/")
            env.redirect(target)
                       # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports at low confidence after a host check" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          def show(env)
            target = env.params.query["next"]
            return unless URI.parse(target).host == "example.com"
            env.redirect(target)
                       # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports at low confidence after an allow-list check" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          def show(env)
            host = URI.parse(env.params.query["next"]).host
            return unless ALLOWED.includes?(host)
            env.redirect(env.params.query["next"])
                       # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports at low confidence after an equality check" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          def show(env)
            target = env.params.query["next"]
            return unless target == "/home"
            env.redirect(target)
                       # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports at low confidence after in? and match checks" do
        expect_issue low, <<-'CRYSTAL', msg: low_msg
          def show(env)
            target = env.params.query["next"]
            return unless target.in?(PAGES) || target =~ /\A\/\w+\z/
            env.redirect(target)
                       # ^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports a checked referer at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          def back(env)
            referer = env.request.headers["Referer"]
            return unless referer.starts_with?("/")
            env.redirect(referer)
                       # ^^^^^^^ error: %{msg}
          end
          CRYSTAL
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

      it "allows values that pass through a safe helper" do
        expect_no_issues safe_helpers, <<-CRYSTAL
          env.redirect(env.params.query["next"].local_only)
          CRYSTAL
      end

      it "flags the same code without the safe helper configured" do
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
  end
end
