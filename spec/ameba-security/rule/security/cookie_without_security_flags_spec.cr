require "../../../spec_helper"

module Ameba::Rule::Security
  describe CookieWithoutSecurityFlags do
    template = CookieWithoutSecurityFlags::MSG_SENSITIVE
    other = CookieWithoutSecurityFlags::MSG_OTHER
    high = CookieWithoutSecurityFlags.from_yaml("MinConfidence: High")
    medium = CookieWithoutSecurityFlags.from_yaml("MinConfidence: Medium")
    low = CookieWithoutSecurityFlags.from_yaml("MinConfidence: Low")
    custom = CookieWithoutSecurityFlags.from_yaml("{MinConfidence: Medium, SensitiveNames: [login]}")

    both = "`secure` and `http_only`"

    describe "default" do
      it "is on and reports only sensitive names" do
        rule = CookieWithoutSecurityFlags.new
        rule.enabled?.should be_true
        rule.min_confidence.should eq Ameba::Security::Confidence::High
        expect_issue rule, <<-CRYSTAL, msg: template % both
          x = HTTP::Cookie.new("session_id", value)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          y = HTTP::Cookie.new("theme", value)
          CRYSTAL
      end
    end

    describe "sensitive names at high" do
      it "flags a session cookie without any flag" do
        expect_issue high, <<-CRYSTAL, msg: template % both
          x = HTTP::Cookie.new("session_id", value)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Session cookie is created without `secure` and `http_only`; pass `secure: true` and `http_only: true`
          CRYSTAL
      end

      it "names only the missing flag" do
        expect_issue high, <<-CRYSTAL, msg: template % "`http_only`"
          x = HTTP::Cookie.new("auth_token", value, secure: true)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Session cookie is created without `http_only`; pass `secure: true` and `http_only: true`
          CRYSTAL
      end

      it "flags a literal false" do
        expect_issue high, <<-CRYSTAL, msg: template % "`secure`"
          x = HTTP::Cookie.new("sid", value, secure: false, http_only: true)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Session cookie is created without `secure`; pass `secure: true` and `http_only: true`
          CRYSTAL
      end

      it "matches names without regard to case" do
        expect_issue high, <<-CRYSTAL, msg: template % both
          x = HTTP::Cookie.new("RememberMe", value)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Session cookie is created without `secure` and `http_only`; pass `secure: true` and `http_only: true`
          CRYSTAL
      end

      it "matches a short name only at the end of a word" do
        expect_no_issues medium, <<-CRYSTAL
          x = HTTP::Cookie.new("sidebar_collapsed", value)
          response.cookies["sidebar_collapsed"] = value
          CRYSTAL
        %w[sid connect.sid PHPSESSID app_sid sessionid JSESSIONID csrftoken].each do |name|
          expect_issue high, <<-CRYSTAL, name: name, msg: template % both
            x = HTTP::Cookie.new("%{name}", value)
              # ^^^^^^^^^^^^^^^^^^^{name}^^^^^^^^^ error: %{msg}
            CRYSTAL
        end
      end

      it "reads a named name argument" do
        expect_issue high, <<-CRYSTAL, msg: template % both
          x = HTTP::Cookie.new(name: "jwt", value: value)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Session cookie is created without `secure` and `http_only`; pass `secure: true` and `http_only: true`
          CRYSTAL
      end

      it "reads the positional flags" do
        expect_issue high, <<-CRYSTAL, msg: template % "`http_only`"
          x = HTTP::Cookie.new("session", value, "/", nil, nil, true)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Session cookie is created without `http_only`; pass `secure: true` and `http_only: true`
          CRYSTAL
      end

      it "uses the configured names" do
        expect_issue custom, <<-CRYSTAL, msg: template % both
          x = HTTP::Cookie.new("login", value)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Session cookie is created without `secure` and `http_only`; pass `secure: true` and `http_only: true`
          CRYSTAL
        expect_no_issues custom, <<-CRYSTAL
          x = HTTP::Cookie.new("session", value)
          CRYSTAL
      end
    end

    describe "other cookies at low" do
      it "flags a cookie with a name that is not sensitive" do
        expect_issue low, <<-CRYSTAL, msg: other % both
          x = HTTP::Cookie.new("theme", value)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Cookie is created without `secure` and `http_only`; set `secure` and `http_only` unless a script must read the cookie
          CRYSTAL
      end

      it "flags a cookie with a name that is not a literal" do
        expect_issue low, <<-CRYSTAL, msg: other % both
          x = HTTP::Cookie.new(key, value)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Cookie is created without `secure` and `http_only`; set `secure` and `http_only` unless a script must read the cookie
          CRYSTAL
      end

      it "does not flag a csrf cookie as sensitive" do
        expect_no_issues medium, <<-CRYSTAL
          x = HTTP::Cookie.new("csrf_cookie", value)
          CRYSTAL
      end
    end

    describe "the cookie shortcut of the response" do
      it "flags a string literal at high for a sensitive name" do
        expect_issue high, <<-'CRYSTAL', msg: template % both
          response.cookies["session_id"] = "#{user.id}-#{nonce}"
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a value that may be a cookie object at medium for a sensitive name" do
        expect_issue medium, <<-CRYSTAL, msg: template % both
          response.cookies["session_id"] = id
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          response.cookies["SID"] = Cookies.sid(domain, sid)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_no_issues high, <<-CRYSTAL
          response.cookies["session_id"] = id
          response.cookies["SID"] = Cookies.sid(domain, sid)
          CRYSTAL
      end

      it "flags another name at low" do
        expect_issue low, <<-CRYSTAL, msg: other % both
          context.response.cookies["theme"] = "dark"
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Cookie is created without `secure` and `http_only`; set `secure` and `http_only` unless a script must read the cookie
          CRYSTAL
      end

      it "allows a cookie object, which the constructor check covers" do
        expect_no_issues low, <<-CRYSTAL
          response.cookies["session"] = HTTP::Cookie.new("session", id, secure: true, http_only: true)
          CRYSTAL
      end

      it "allows an empty value" do
        expect_no_issues low, <<-CRYSTAL
          response.cookies["session"] = ""
          CRYSTAL
      end

      it "ignores the cookies of a request and of other objects" do
        expect_no_issues low, <<-CRYSTAL
          request.cookies["session"] = id
          jar.cookies["session"] = id
          CRYSTAL
      end
    end

    describe "a cookie that a client sends" do
      it "allows a cookie added to a request" do
        expect_no_issues low, <<-CRYSTAL
          def exec(request : HTTP::Request)
            request.cookies << HTTP::Cookie.new(name: "session", value: token)
            request.cookies["session"] = HTTP::Cookie.new("session", token)
          end
          CRYSTAL
      end

      it "allows a cookie written to request headers" do
        expect_no_issues low, <<-CRYSTAL
          cookies = HTTP::Cookies{HTTP::Cookie.new("session", token)}
          cookies.add_request_headers(headers)
          cookie = HTTP::Cookie.new("session", token)
          headers["Cookie"] = cookie.to_cookie_header
          headers["Cookie"] = HTTP::Cookie.new("session", token).to_cookie_header
          CRYSTAL
      end

      it "flags a cookie that also goes to the response" do
        expect_issue high, <<-CRYSTAL, msg: template % both
          def set(ctx, key)
            cookie = HTTP::Cookie.new("session", key)
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            ctx.request.cookies << cookie
            ctx.response.cookies << cookie
          end
          CRYSTAL
      end

      it "flags a cookie added to the response and one in a response jar" do
        expect_issue high, <<-CRYSTAL, msg: template % both
          context.response.cookies << HTTP::Cookie.new("session", key)
                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
        expect_issue high, <<-CRYSTAL, msg: template % both
          cookies = HTTP::Cookies{HTTP::Cookie.new("session", key)}
                                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          cookies.add_response_headers(headers)
          CRYSTAL
      end
    end

    describe "flags set after the constructor" do
      it "counts secure= and http_only= on the variable" do
        expect_no_issues low, <<-CRYSTAL
          cookie = HTTP::Cookie.new("session", value)
          cookie.secure = true
          cookie.http_only = true
          CRYSTAL
      end

      it "names the flag that is still missing" do
        expect_issue high, <<-CRYSTAL, msg: template % "`http_only`"
          cookie = HTTP::Cookie.new("session", value)
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Session cookie is created without `http_only`; pass `secure: true` and `http_only: true`
          cookie.secure = true
          CRYSTAL
      end

      it "does not count a setter of another variable or a false value" do
        expect_issue high, <<-CRYSTAL, msg: template % both
          cookie = HTTP::Cookie.new("session", value)
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Session cookie is created without `secure` and `http_only`; pass `secure: true` and `http_only: true`
          other.secure = true
          cookie.http_only = false
          CRYSTAL
      end
    end

    describe "names held in constants" do
      it "resolves a constant of the file" do
        expect_issue high, <<-CRYSTAL, msg: template % both
          COOKIE_NAME = "session_id"
          x = HTTP::Cookie.new(COOKIE_NAME, value)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: Session cookie is created without `secure` and `http_only`; pass `secure: true` and `http_only: true`
          CRYSTAL
      end
    end

    describe "exclusions" do
      it "does not flag a cookie with both flags" do
        expect_no_issues low, <<-CRYSTAL
          x = HTTP::Cookie.new("session", value, secure: true, http_only: true)
          CRYSTAL
      end

      it "counts a variable or call as set" do
        expect_no_issues low, <<-CRYSTAL
          x = HTTP::Cookie.new("session", value, secure: config.secure, http_only: http_only)
          y = HTTP::Cookie.new("session", value, "/", nil, nil, secure, http_only)
          CRYSTAL
      end

      it "does not flag a cookie with an empty value" do
        expect_no_issues low, <<-CRYSTAL
          x = HTTP::Cookie.new("session", "", path: "/")
          y = HTTP::Cookie.new(name: "session", value: "")
          CRYSTAL
      end

      it "does not flag other classes" do
        expect_no_issues low, <<-CRYSTAL
          x = Session::Cookie.new("session", value)
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues low, <<-CRYSTAL, path: "src/thing_spec.cr"
          x = HTTP::Cookie.new("session", value)
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues low, <<-CRYSTAL
          macro make(name)
            HTTP::Cookie.new({{ name }}, value)
          end
          CRYSTAL
      end
    end
  end
end
