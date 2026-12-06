require "../../../spec_helper"

module Ameba::Rule::Security
  describe ServerSideRequestForgery do
    msg = ServerSideRequestForgery::MSG
    may_msg = ServerSideRequestForgery::MAY_MSG
    checked_msg = ServerSideRequestForgery::CHECKED_MSG
    subject = ServerSideRequestForgery.new
    medium = ServerSideRequestForgery.from_yaml("MinConfidence: Medium")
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

      it "flags an address passed by name" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          HTTP::Client.get(url: params["url"])
                              # ^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.exec("GET", url: params["url"])
                                      # ^^^^^^^^^^^^^ error: %{msg}
          Halite.get(uri: params["url"])
                        # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not take the method of HTTP::Client.exec for the address" do
        expect_no_issues medium, <<-CRYSTAL
          HTTP::Client.exec(params["verb"], "https://api.example.com/items")
          HTTP::Client.exec(params["verb"])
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
            @[ARTA::Get("/proxy")]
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
            @[ARTA::Get("/proxy")]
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

    describe "clients" do
      it "flags a Halite chain that ends in a verb" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Halite.headers({"a" => "b"}).timeout(3).get(params["url"])
                                                    # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags Halite.request after the verb" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Halite.request("get", params["url"])
                              # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the endpoint of a Halite chain" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Halite.endpoint(params["url"]).get("/items")
                        # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a path on a fixed Halite endpoint" do
        expect_no_issues subject, <<-CRYSTAL
          Halite.endpoint("https://api.example.com").get(params["path"])
          CRYSTAL
      end

      it "flags Crest::Request.execute and Crest::Resource.new" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          Crest::Request.execute(:get, params["url"])
                                     # ^^^^^^^^^^^^^ error: %{msg}
          Crest::Resource.new(params["url"])
                            # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not treat verbs of other clients as sinks" do
        expect_no_issues subject, <<-CRYSTAL
          Halite.exec(params["url"])
          Crest.exec(params["url"])
          HTTP::Client.request(params["url"])
          Other.headers({"a" => "b"}).get(params["url"])
          CRYSTAL
      end

      it "flags a URI built from a request host" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          HTTP::Client.get(URI.new(scheme: "https", host: params["host"]))
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a URI held in a local that is built from a positional host" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          uri = URI.new("https", params["host"])
          HTTP::Client.get(uri)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a URI whose host is fixed" do
        expect_no_issues medium, <<-CRYSTAL
          HTTP::Client.get(URI.new(scheme: "https", host: "api.example.com", path: params["path"]))
          HTTP::Client.get(URI.new(scheme: "https", host: "api.example.com", path: params["path"]).to_s)
          uri = URI.new(scheme: "https", host: "api.example.com", path: params["path"])
          HTTP::Client.get(uri)
          CRYSTAL
      end
    end

    describe "closed hosts" do
      it "allows a constant that holds scheme and host, followed by a slash" do
        expect_no_issues subject, <<-'CRYSTAL'
          API_ROOT = "https://api.example.com"
          HTTP::Client.get("#{API_ROOT}/#{params["path"]}?#{params["query"]}")
          CRYSTAL
      end

      it "allows a local that holds scheme and host, followed by a slash" do
        expect_no_issues subject, <<-'CRYSTAL'
          root = "https://api.example.com"
          HTTP::Client.get("#{root}/items/#{params["id"]}")
          CRYSTAL
      end

      it "flags a constant host followed directly by a dynamic part" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          API_ROOT = "https://api.example.com"
          HTTP::Client.get("#{API_ROOT}#{params["path"]}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a literal host followed directly by a dynamic part" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          HTTP::Client.get("https://api.example.com#{params["path"]}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "origins" do
      it "reports a replacement argument at medium confidence" do
        expect_no_issues subject, <<-CRYSTAL
          template = "https://api.example.com/{id}"
          HTTP::Client.get(template.gsub("{id}", params["id"]))
          CRYSTAL
        expect_no_issues subject, <<-CRYSTAL
          HTTP::Client.get(default_url.gsub("{id}", params["id"]))
          CRYSTAL
        expect_issue medium, <<-CRYSTAL, may_msg: may_msg
          HTTP::Client.get(default_url.gsub("{id}", params["id"]))
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
          CRYSTAL
      end

      it "reports a value that went through a project method at medium confidence" do
        expect_issue medium, <<-CRYSTAL, may_msg: may_msg
          HTTP::Client.get(rewrite(params["url"]))
                         # ^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
          CRYSTAL
      end

      it "does not report a value read from a table by a request key" do
        expect_no_issues medium, <<-CRYSTAL
          HTTP::Client.get(SERVICES[params["name"]])
          CRYSTAL
      end
    end

    describe "host checks" do
      it "lowers the level to medium when the value is matched" do
        expect_issue medium, <<-CRYSTAL, msg: checked_msg
          url = params["url"]
          return unless url.matches?(/\\Ahttps:\\/\\/example\\.com\\//)
          HTTP::Client.get(url)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "hides a checked value by default" do
        expect_no_issues subject, <<-CRYSTAL
          url = params["url"]
          return unless url.starts_with?("https://example.com/")
          HTTP::Client.get(url)
          CRYSTAL
      end

      it "does not count a check made in another route block" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          get "/a" do |env|
            url = env.params.query["url"]
            halt env unless url.starts_with?("https://example.com/")
          end

          get "/b" do |env|
            url = env.params.query["url"]
            HTTP::Client.get(url)
                           # ^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "lowers the level to medium when the parsed host is checked" do
        expect_issue medium, <<-CRYSTAL, msg: checked_msg
          url = params["url"]
          return unless ALLOWED.includes?(URI.parse(url).host)
          HTTP::Client.get(url)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "lowers the level to medium when a local holds the host" do
        expect_issue medium, <<-CRYSTAL, msg: checked_msg
          url = params["url"]
          host = URI.parse(url).host
          return unless host.in?(ALLOWED)
          HTTP::Client.get(url)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "lowers the level to medium when the address is a parsed URI with a checked host" do
        expect_issue medium, <<-CRYSTAL, msg: checked_msg
          uri = URI.parse(params["url"])
          return unless uri.host == "example.com"
          HTTP::Client.get(uri)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "lowers the level to medium when the request value is checked directly" do
        expect_issue medium, <<-CRYSTAL, msg: checked_msg
          return unless params["url"].ends_with?(".example.com")
          HTTP::Client.get(params["url"])
                         # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "lowers the level to medium with a pattern match operator" do
        expect_issue medium, <<-CRYSTAL, msg: checked_msg
          url = params["url"]
          return unless url =~ /example/
          HTTP::Client.get(url)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "lowers the level to medium when the host is read with a fallback and the address is converted to a string" do
        expect_issue medium, <<-CRYSTAL, msg: checked_msg
          uri = URI.parse(params["url"])
          host = uri.host || return
          return unless ALLOWED.includes?(host)
          HTTP::Client.get(uri.to_s)
                         # ^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not count a check that comes after the call" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          url = params["url"]
          HTTP::Client.get(url)
                         # ^^^ error: %{msg}
          return unless url.starts_with?("https://example.com/")
          CRYSTAL
      end

      it "counts a check written after the call as its condition" do
        expect_no_issues subject, <<-CRYSTAL
          url = params["url"]
          HTTP::Client.get(url) if ALLOWED.includes?(URI.parse(url).host)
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

    describe "request data under a parameters name" do
      it "reports the accessor of the framework without receiver" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def fetch
            HTTP::Client.get(params["url"])
                           # ^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not report an argument called params at the default level" do
        expect_no_issues subject, <<-CRYSTAL
          def fetch(params)
            HTTP::Client.get(params["url"])
          end
          CRYSTAL
      end

      it "reports an argument called params one level lower" do
        expect_issue medium, <<-CRYSTAL, msg: may_msg
          def fetch(params)
            HTTP::Client.get(params["url"])
                           # ^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end
  end
end
