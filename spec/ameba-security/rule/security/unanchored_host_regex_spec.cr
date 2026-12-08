require "../../../spec_helper"

module Ameba::Rule::Security
  describe UnanchoredHostRegex do
    host_msg = UnanchoredHostRegex::MSG_HOST
    maybe_msg = UnanchoredHostRegex::MSG_MAY
    subject = UnanchoredHostRegex.new
    high = UnanchoredHostRegex.from_yaml("MinConfidence: High")
    medium = UnanchoredHostRegex.from_yaml("MinConfidence: Medium")
    low = UnanchoredHostRegex.from_yaml("MinConfidence: Low")
    custom = UnanchoredHostRegex.from_yaml("{MinConfidence: Medium, HostNames: [site_name]}")
    extra = UnanchoredHostRegex.from_yaml("{MinConfidence: Low, ExtraSources: [current_params]}")

    describe "documented host accessors" do
      it "flags matches? on the request hostname" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.hostname.matches?(/\\.example\\.com/)
                                      # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the host of a URI" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = uri.host.matches?(/\\.example\\.com/)
                              # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags hostname with =~" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = uri.hostname =~ /\\.example\\.com/
                            # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a regex on the left of =~" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = /\\.example\\.com/ =~ request.hostname
            # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags match with a regex argument" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.hostname.match(/\\.example\\.com/)
                                   # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags match! with a regex argument" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.hostname.match!(/\\.example\\.com/)
                                    # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a regex receiver with matches?" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = /\\.example\\.com/.matches?(request.hostname)
            # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a regex receiver with match" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = /\\.example\\.com/.match(request.hostname)
            # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the Origin header" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.headers["Origin"].matches?(/\\.example\\.com/)
                                               # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the Host header with a nilable lookup" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.headers["Host"]?.try &.matches?(/\\.example\\.com/)
                                                    # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the Referer header through fetch" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.headers.fetch("Referer", "").matches?(/\\.example\\.com/)
                                                          # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a renamed local that holds a host header" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          site = request.headers["Origin"].downcase
          x = /\\.example\\.com/.matches?(site)
            # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a case branch on a host" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          case request.hostname
          when /\\.example\\.com/
             # ^^^^^^^^^^^^^^^^ error: %{msg}
            x = 1
          end
          CRYSTAL
      end

      it "flags a pattern with only a start anchor" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.hostname.matches?(/\\A.*\\.example\\.com/)
                                      # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a pattern with only an end anchor" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.hostname.matches?(/.*\\.example\\.com\\z/)
                                      # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a multi-line pattern with line anchors" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.hostname.matches?(/^.*\\.example\\.com$/m)
                                      # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a pattern made with Regex.new" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.hostname.matches?(Regex.new("\\\\.example\\\\.com"))
                                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a pattern made with Regex.new and the multi-line option" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.hostname.matches?(Regex.new("^.*\\\\.example\\\\.com$", Regex::Options::MULTILINE))
                                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a match made through try with a block" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.hostname.try { |name| name.matches?(/\\.example\\.com/) }
                                                        # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a match made through try with a short block" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = request.hostname.try &.matches?(/\\.example\\.com/)
                                            # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "host names" do
      it "flags a value named host" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = host.matches?(/\\.example\\.com/)
                          # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a value named origin" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = origin =~ /\\.example\\.com/
                      # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a method call named domain" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = site.domain.matches?(/\\.example\\.com/)
                                 # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a hash key named referer" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = headers["Referer"].matches?(/\\.example\\.com/)
                                        # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a name through downcase" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = host.downcase.matches?(/\\.example\\.com/)
                                   # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a configured host name" do
        expect_issue custom, <<-CRYSTAL, msg: host_msg
          x = site_name.matches?(/\\.example\\.com/)
                               # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a url without a start anchor" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = url.matches?(/\\.example\\.com\\z/)
                         # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a host without a start anchor" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = host.matches?(/\\.example\\.com\\z/)
                          # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a caret that only negates a character class" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = url.matches?(/[^\\/]+\\.example\\.com\\z/)
                         # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a case branch on a host name" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          case host
          when /\\.example\\.com/
             # ^^^^^^^^^^^^^^^^ error: %{msg}
            x = 1
          end
          CRYSTAL
      end
    end

    describe "values of unknown meaning" do
      it "flags a request parameter at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: maybe_msg
          x = params["site"] =~ /\\.example\\.com/
                              # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a configured extra source at low confidence" do
        expect_issue extra, <<-CRYSTAL, msg: maybe_msg
          x = current_params.matches?(/\\.example\\.com/)
                                    # ^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "ignores a local of unknown meaning that is not request data" do
        expect_no_issues low, <<-CRYSTAL
          x = site.matches?(/\\.example\\.com/)
          CRYSTAL
      end

      it "flags a routed parameter at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: maybe_msg
          @[ARTA::Get("/check")]
          def check(site : String)
            x = site.matches?(/\\.example\\.com/)
                            # ^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a case branch on request data of unknown meaning" do
        expect_issue low, <<-CRYSTAL, msg: maybe_msg
          case params["site"]
          when /\\.example\\.com/
             # ^^^^^^^^^^^^^^^^ error: %{msg}
            x = 1
          end
          CRYSTAL
      end

      it "flags a pattern with a start anchor only at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: maybe_msg
          x = params["site"].matches?(/\\A.*\\.example\\.com/)
                                    # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not report request data that went through a method the rule cannot see into" do
        expect_no_issues low, <<-CRYSTAL
          x = Cleaner.clean(params["site"]).matches?(/\\.example\\.com/)
          CRYSTAL
      end

      it "ignores a file extension in request data" do
        expect_no_issues low, <<-CRYSTAL
          x = params["file"].matches?(/\\.json/)
          CRYSTAL
      end

      it "hides request data of unknown meaning at the medium level" do
        expect_no_issues medium, <<-CRYSTAL
          x = params["site"].matches?(/\\.example\\.com/)
          CRYSTAL
      end

      it "ignores a request path" do
        expect_no_issues low, <<-CRYSTAL
          x = request.path.matches?(/\\.example\\.com/)
          CRYSTAL
      end

      it "ignores a request path held by a local" do
        expect_no_issues low, <<-CRYSTAL
          path = request.path
          x = path.matches?(/\\.example\\.com/)
          CRYSTAL
      end

      it "ignores the request query" do
        expect_no_issues low, <<-CRYSTAL
          x = request.query.matches?(/\\.example\\.com/)
          CRYSTAL
      end
    end

    describe "anchors" do
      it "allows both anchors with z" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/\\A.*\\.example\\.com\\z/)
          CRYSTAL
      end

      it "allows both anchors with Z" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/\\A.*\\.example\\.com\\Z/)
          CRYSTAL
      end

      it "allows ^ and $" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/^.*\\.example\\.com$/)
          CRYSTAL
      end

      it "allows A and z with the multi-line option" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/\\A.*\\.example\\.com\\z/m)
          CRYSTAL
      end

      it "allows both anchors on a url" do
        expect_no_issues low, <<-CRYSTAL
          x = url.matches?(/\\Ahttps:\\/\\/.*\\.example\\.com\\z/)
          CRYSTAL
      end

      it "allows a case branch with both anchors" do
        expect_no_issues low, <<-CRYSTAL
          case host
          when /\\A.*\\.example\\.com\\z/
            x = 1
          end
          CRYSTAL
      end

      it "allows a Regex.new pattern with both anchors" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(Regex.new("\\\\A.*\\\\.example\\\\.com\\\\z"))
          CRYSTAL
      end

      it "does not count an escaped dollar sign" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = host.matches?(/\\A.*\\.example\\.com\\$/)
                          # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not count $ with the multi-line option" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = host.matches?(/\\A.*\\.example\\.com$/m)
                          # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not count ^ with the multi-line option" do
        expect_issue medium, <<-CRYSTAL, msg: host_msg
          x = host.matches?(/^.*\\.example\\.com\\z/m)
                          # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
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
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/\\.[0-9]+/)
          CRYSTAL
      end

      it "ignores an unescaped dot" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(/.com/)
          CRYSTAL
      end

      it "ignores a regex built by interpolation" do
        expect_no_issues low, <<-'CRYSTAL'
          x = host.matches?(/\.#{suffix}\s/)
          CRYSTAL
      end

      it "ignores a Regex.new from a variable" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(Regex.new(pattern))
          CRYSTAL
      end

      it "ignores another Regex class" do
        expect_no_issues low, <<-CRYSTAL
          x = host.matches?(Other::Regex.new("\\\\.example\\\\.com"))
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

      it "does not read a try block on another variable as a host" do
        expect_no_issues medium, <<-CRYSTAL
          x = request.hostname.try { |name| other.matches?(/\\.example\\.com/) }
          CRYSTAL
      end
    end

    describe "default and file filters" do
      it "reports nothing at high confidence for a host" do
        expect_no_issues high, <<-CRYSTAL
          x = request.hostname.matches?(/\\.example\\.com/)
          CRYSTAL
      end

      it "reports nothing by default for request data of unknown meaning" do
        expect_no_issues subject, <<-CRYSTAL
          x = params["site"].matches?(/\\.example\\.com/)
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues low, <<-CRYSTAL, path: "src/thing_spec.cr"
          x = host.matches?(/\\.example\\.com/)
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
  end
end
