require "../../../spec_helper"

module Ameba::Rule::Security
  describe UnanchoredHostRegex do
    request_msg = UnanchoredHostRegex::REQUEST_MSG
    name_msg = UnanchoredHostRegex::NAME_MSG
    subject = UnanchoredHostRegex.new
    medium = UnanchoredHostRegex.from_yaml("MinConfidence: Medium")
    low = UnanchoredHostRegex.from_yaml("MinConfidence: Low")
    custom = UnanchoredHostRegex.from_yaml("{MinConfidence: Low, HostNames: [site_name]}")
    sourced = UnanchoredHostRegex.from_yaml("{MinConfidence: Medium, ExtraSources: [current_params]}")

    describe "request data" do
      it "flags matches? on the request host" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          x = request.hostname.matches?(/\\.example\\.com/)
                                      # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a request parameter matched with =~" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          x = params["site"] =~ /\\.example\\.com/
                              # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a regex on the left of =~" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          x = /\\.example\\.com/ =~ request.hostname
            # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags match with a regex argument" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          x = request.hostname.match(/\\.example\\.com/)
                                   # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a regex receiver with matches?" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          x = /\\.example\\.com/.matches?(request.hostname)
            # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a regex receiver with match" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          x = /\\.example\\.com/.match(request.hostname)
            # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a value traced through a local variable" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          site = params["site"].downcase
          x = /\\.example\\.com/.matches?(site)
            # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a case branch on request data" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          case params["site"]
          when /\\.example\\.com/
             # ^^^^^^^^^^^^^^^^ error: %{msg}
            x = 1
          end
          CRYSTAL
      end

      it "flags a pattern with only a start anchor" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          x = request.hostname.matches?(/\\A.*\\.example\\.com/)
                                      # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a multi-line pattern with line anchors" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          x = request.hostname.matches?(/^.*\\.example\\.com$/m)
                                      # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a routed parameter" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          @[Get("/check")]
          def check(site : String)
            x = site.matches?(/\\.example\\.com/)
                            # ^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a configured extra source" do
        expect_issue sourced, <<-CRYSTAL, msg: request_msg
          x = current_params.matches?(/\\.example\\.com/)
                                    # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "host names" do
      it "flags a value named host" do
        expect_issue low, <<-CRYSTAL, msg: name_msg
          x = host.matches?(/\\.example\\.com/)
                          # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a value named origin" do
        expect_issue low, <<-CRYSTAL, msg: name_msg
          x = origin =~ /\\.example\\.com/
                      # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a method call named domain" do
        expect_issue low, <<-CRYSTAL, msg: name_msg
          x = site.domain.matches?(/\\.example\\.com/)
                                 # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a hash key named referer" do
        expect_issue low, <<-CRYSTAL, msg: name_msg
          x = headers["Referer"].matches?(/\\.example\\.com/)
                                        # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a name through downcase" do
        expect_issue low, <<-CRYSTAL, msg: name_msg
          x = host.downcase.matches?(/\\.example\\.com/)
                                   # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a configured host name" do
        expect_issue custom, <<-CRYSTAL, msg: name_msg
          x = site_name.matches?(/\\.example\\.com/)
                               # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a url without a start anchor" do
        expect_issue low, <<-CRYSTAL, msg: name_msg
          x = url.matches?(/\\.example\\.com\\z/)
                         # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a caret that only negates a character class" do
        expect_issue low, <<-CRYSTAL, msg: name_msg
          x = url.matches?(/[^\\/]+\\.example\\.com\\z/)
                         # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a case branch on a host name" do
        expect_issue low, <<-CRYSTAL, msg: name_msg
          case host
          when /\\.example\\.com/
             # ^^^^^^^^^^^^^^^^ error: %{msg}
            x = 1
          end
          CRYSTAL
      end
    end

    describe "anchors" do
      it "allows z" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/\\.example\\.com\\z/)
          CRYSTAL
      end

      it "allows Z" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/\\.example\\.com\\Z/)
          CRYSTAL
      end

      it "allows $" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/\\.example\\.com$/)
          CRYSTAL
      end

      it "allows both anchors on a url" do
        expect_no_issues low, <<-CRYSTAL
          x = url.matches?(/\\Ahttps:\\/\\/.*\\.example\\.com\\z/)
          CRYSTAL
      end

      it "allows ^ and $ on a url" do
        expect_no_issues low, <<-CRYSTAL
          x = url.matches?(/^https:\\/\\/.*\\.example\\.com$/)
          CRYSTAL
      end

      it "does not ask for a start anchor on a plain host" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/\\.example\\.com\\z/)
          CRYSTAL
      end

      it "allows a case branch with an end anchor" do
        expect_no_issues low, <<-CRYSTAL
          case host
          when /\\.example\\.com\\z/
            x = 1
          end
          CRYSTAL
      end

      it "allows z with the multi-line option" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/\\.example\\.com\\z/m)
          CRYSTAL
      end

      it "does not count an escaped dollar sign" do
        expect_issue low, <<-CRYSTAL, msg: name_msg
          x = host.matches?(/\\.example\\.com\\$/)
                          # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not count $ with the multi-line option" do
        expect_issue low, <<-CRYSTAL, msg: name_msg
          x = host.matches?(/\\.example\\.com$/m)
                          # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "exclusions" do
      it "ignores a pattern without a host name" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/\\Aexample/)
          CRYSTAL
      end

      it "ignores a dot followed by digits" do
        expect_no_issues low, <<-'CRYSTAL'
          x = host.matches?(/\.\d+/)
          CRYSTAL
      end

      it "ignores an unescaped dot" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/.com/)
          CRYSTAL
      end

      it "ignores a value that is not host-like" do
        expect_no_issues low, <<-CRYSTAL
          x = title.matches?(/\\.example\\.com/)
          CRYSTAL
      end

      it "ignores a regex built by interpolation" do
        expect_no_issues low, <<-'CRYSTAL'
          x = host.matches?(/\.#{suffix}\s/)
          CRYSTAL
      end

      it "ignores a call that is not a match" do
        expect_no_issues low, <<-CRYSTAL
          x = host.starts_with?(/\\.example\\.com/)
          CRYSTAL
      end

      it "ignores a string argument" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(".example.com")
          CRYSTAL
      end

      it "ignores a call without a receiver" do
        expect_no_issues low, <<-CRYSTAL
          x = matches?(/\\.example\\.com/)
          CRYSTAL
      end

      it "ignores a case on a value that is not host-like" do
        expect_no_issues low, <<-CRYSTAL
          case title
          when /\\.example\\.com/
            x = 1
          end
          CRYSTAL
      end

      it "ignores a parameter with a number type" do
        expect_no_issues low, <<-CRYSTAL
          @[Get("/check")]
          def check(site : Int32)
            x = site.matches?(/\\.example\\.com/)
          end
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues low, <<-CRYSTAL
          macro check
            host.matches?(/\\.example\\.com/)
          end
          CRYSTAL
      end
    end

    describe "confidence levels" do
      it "reports a medium shape when medium is chosen" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          x = request.hostname.matches?(/\\.example\\.com/)
                                      # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "hides a low shape when medium is chosen" do
        expect_no_issues medium, <<-CRYSTAL
          x = host.matches?(/\\.example\\.com/)
          CRYSTAL
      end

      it "reports nothing by default for request data" do
        expect_no_issues subject, <<-CRYSTAL
          x = request.hostname.matches?(/\\.example\\.com/)
          CRYSTAL
      end

      it "reports nothing by default for a host name" do
        expect_no_issues subject, <<-CRYSTAL
          x = host.matches?(/\\.example\\.com/)
          CRYSTAL
      end
    end

    describe "spec files" do
      it "skips spec files" do
        expect_no_issues low, <<-CRYSTAL, path: "src/thing_spec.cr"
          x = host.matches?(/\\.example\\.com/)
          CRYSTAL
      end
    end
  end
end
