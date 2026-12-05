require "../../../spec_helper"

module Ameba::Rule::Security
  describe ServerSideRequestForgery do
    msg = ServerSideRequestForgery::MSG
    checked_msg = ServerSideRequestForgery::CHECKED_MSG
    subject = ServerSideRequestForgery.new
    low = ServerSideRequestForgery.from_yaml("MinConfidence: Low")
    extra = ServerSideRequestForgery.from_yaml("{ExtraSinks: [Fetcher.fetch, download]}")
    sanitized = ServerSideRequestForgery.from_yaml("Sanitizers: [Url.validate]")
    sourced = ServerSideRequestForgery.from_yaml("ExtraSources: [current_params]")

    describe "sinks" do
      %w[get post put patch delete head options].each do |verb|
        it "flags HTTP::Client.#{verb} with request data" do
          expect_issue subject, <<-CRYSTAL, msg: msg
            x = HTTP::Client.#{verb}(params["url"])
                #{" " * (verb.size + 12)}# ^^^^^^^^^^^^^ error: %{msg}
            CRYSTAL
        end
      end

      it "flags HTTP::Client.get with a block" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          HTTP::Client.get(params["url"]) do |response|
                         # ^^^^^^^^^^^^^ error: %{msg}
            response.body_io
          end
          CRYSTAL
      end

      it "flags the address of HTTP::Client.exec after the method" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          HTTP::Client.exec("GET", params["url"])
                                 # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags HTTP::Client.new with a host" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          client = HTTP::Client.new(params["host"])
                                  # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags HTTP::Client.new with a named host" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          client = HTTP::Client.new(host: params["host"], port: 80)
                                        # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags HTTP::Client.new with a named uri" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          client = HTTP::Client.new(uri: URI.parse(params["url"]))
                                       # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a request through a Crest verb" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Crest.get(params["url"])
                  # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a request through a Halite verb" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Halite.post(params["url"], json: {a: 1})
                    # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a literal address" do
        expect_no_issues subject, <<-CRYSTAL
          HTTP::Client.get("https://api.example.com/items")
          CRYSTAL
      end

      it "allows other receivers" do
        expect_no_issues subject, <<-CRYSTAL
          cache.get(params["url"])
          CRYSTAL
      end

      it "allows a value of unknown origin" do
        expect_no_issues subject, <<-CRYSTAL
          def fetch(url)
            HTTP::Client.get(url)
          end
          CRYSTAL
      end
    end

    describe "flow" do
      it "flags a parsed URI" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          HTTP::Client.get(URI.parse(params["url"]))
                         # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a local assigned from request data" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          url = params["url"]
          HTTP::Client.get(url)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a local assigned from a parsed URI" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          uri = URI.parse(params["url"])
          HTTP::Client.get(uri)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an interpolation with a dynamic host" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          HTTP::Client.get("https://#{params["host"]}/x")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a literal that ends inside the host" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          HTTP::Client.get("https://api-#{params["name"]}.example.com/")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a concatenation with a dynamic host" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          HTTP::Client.get("https://" + params["host"] + "/x")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a host that ends without a slash" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          HTTP::Client.get("https://api.example.com" + params["path"])
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a routed parameter" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          class Proxy
            @[Route::Get("/proxy")]
            def show(target : String)
              HTTP::Client.get(target)
                             # ^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "ignores a routed parameter of another type" do
        expect_no_issues subject, <<-CRYSTAL
          class Proxy
            @[Route::Get("/proxy")]
            def show(target : Int32)
              HTTP::Client.get(target)
            end
          end
          CRYSTAL
      end

      it "ignores a parameter without a route annotation" do
        expect_no_issues subject, <<-CRYSTAL
          class Proxy
            def show(target : String)
              HTTP::Client.get(target)
            end
          end
          CRYSTAL
      end
    end

    describe "fixed host" do
      it "allows an interpolated path" do
        expect_no_issues subject, <<-'CRYSTAL'
          HTTP::Client.get("https://api.example.com/items/#{params["id"]}")
          CRYSTAL
      end

      it "allows a concatenated path" do
        expect_no_issues subject, <<-CRYSTAL
          HTTP::Client.get("https://api.example.com/items/" + params["id"])
          CRYSTAL
      end

      it "allows a fixed host held in a local" do
        expect_no_issues subject, <<-'CRYSTAL'
          url = "https://api.example.com/items/#{params["id"]}"
          HTTP::Client.get(url)
          CRYSTAL
      end

      it "allows a fixed host with a port" do
        expect_no_issues subject, <<-'CRYSTAL'
          HTTP::Client.get("http://service:8080/items/#{params["id"]}")
          CRYSTAL
      end
    end

    describe "host checks" do
      it "reports low when the value is matched" do
        expect_issue low, <<-CRYSTAL, msg: checked_msg
          url = params["url"]
          return unless url.matches?(/\\Ahttps:\\/\\/example\\.com\\//)
          HTTP::Client.get(url)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "hides the low report by default" do
        expect_no_issues subject, <<-CRYSTAL
          url = params["url"]
          return unless url.starts_with?("https://example.com/")
          HTTP::Client.get(url)
          CRYSTAL
      end

      it "reports low when the parsed host is checked" do
        expect_issue low, <<-CRYSTAL, msg: checked_msg
          url = params["url"]
          return unless ALLOWED.includes?(URI.parse(url).host)
          HTTP::Client.get(url)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "reports low when a local holds the host" do
        expect_issue low, <<-CRYSTAL, msg: checked_msg
          url = params["url"]
          host = URI.parse(url).host
          return unless host.in?(ALLOWED)
          HTTP::Client.get(url)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "reports low when the address is a parsed URI with a checked host" do
        expect_issue low, <<-CRYSTAL, msg: checked_msg
          uri = URI.parse(params["url"])
          return unless uri.host == "example.com"
          HTTP::Client.get(uri)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "reports low when the request value is checked directly" do
        expect_issue low, <<-CRYSTAL, msg: checked_msg
          return unless params["url"].ends_with?(".example.com")
          HTTP::Client.get(params["url"])
                         # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports low with a pattern match operator" do
        expect_issue low, <<-CRYSTAL, msg: checked_msg
          url = params["url"]
          return unless url =~ /example/
          HTTP::Client.get(url)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "reports low when the host is read with a fallback and the address is converted to a string" do
        expect_issue low, <<-CRYSTAL, msg: checked_msg
          uri = URI.parse(params["url"])
          host = uri.host || return
          return unless ALLOWED.includes?(host)
          HTTP::Client.get(uri.to_s)
                         # ^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "stays high when an unrelated value is checked" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          url = params["url"]
          return unless name.starts_with?("a")
          HTTP::Client.get(url)
                         # ^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "properties" do
      it "flags extra sinks" do
        expect_issue extra, <<-CRYSTAL, msg: msg
          Fetcher.fetch(params["url"])
                      # ^^^^^^^^^^^^^ error: %{msg}
          download(params["url"])
                 # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a value that passed a sanitizer" do
        expect_no_issues sanitized, <<-CRYSTAL
          HTTP::Client.get(Url.validate(params["url"]))
          CRYSTAL
      end

      it "still flags other values with a sanitizer configured" do
        expect_issue sanitized, <<-CRYSTAL, msg: msg
          HTTP::Client.get(params["url"])
                         # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags extra sources" do
        expect_issue sourced, <<-CRYSTAL, msg: msg
          HTTP::Client.get(current_params["url"])
                         # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "skips" do
      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/thing_spec.cr"
          HTTP::Client.get(params["url"])
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro fetch
            HTTP::Client.get(params["url"])
          end
          CRYSTAL
      end
    end
  end
end
