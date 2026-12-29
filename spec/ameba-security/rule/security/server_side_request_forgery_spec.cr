require "../../../spec_helper"

module Ameba::Rule::Security
  describe ServerSideRequestForgery do
    msg = ServerSideRequestForgery::MSG
    may_msg = ServerSideRequestForgery::MSG_MAY
    checked_msg = ServerSideRequestForgery::MSG_CHECKED
    subject = ServerSideRequestForgery.new
    medium = ServerSideRequestForgery.from_yaml("MinConfidence: Medium")
    extra = ServerSideRequestForgery.from_yaml("{ExtraSinks: [Fetcher.fetch, download]}")
    sanitized = ServerSideRequestForgery.from_yaml("ExtraSanitizers: [Url.validate]")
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

      it "allows a constant that ends with a slash, followed by a dynamic part" do
        expect_no_issues medium, <<-'CRYSTAL'
          API_ROOT = "https://api.example.com/"
          HTTP::Client.get("#{API_ROOT}#{params["id"]}")
          CRYSTAL
      end

      it "flags a literal host followed directly by a dynamic part" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          HTTP::Client.get("https://api.example.com#{params["path"]}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a host from configuration, followed by a slash" do
        expect_no_issues medium, <<-'CRYSTAL'
          API_URL = ENV["API_URL"]
          HTTP::Client.get("#{API_URL}/users/#{params["id"]}")
          HTTP::Client.get(API_URL + "/" + params["id"])
          HTTP::Client.get("#{config.base_url}/x?id=#{params["id"]}")
          HTTP::Client.get("https://#{CONFIG.host}/#{params["id"]}")
          CRYSTAL
      end

      it "allows a port from configuration, followed by a slash" do
        expect_no_issues medium, <<-'CRYSTAL'
          PORT = ENV["PORT"]
          HTTP::Client.get("https://api.example.com:#{PORT}/users/#{params["id"]}")

          def fetch(base, port)
            HTTP::Client.get("#{base}:#{port}/#{params["id"]}")
          end
          CRYSTAL
      end

      it "allows an empty port and an escape in the user info of a fixed host" do
        expect_no_issues medium, <<-'CRYSTAL'
          HTTP::Client.get("https://api.example.com:/items/#{params["id"]}")
          HTTP::Client.get("https://bot:p%40ss@api.example.com/items/#{params["id"]}")
          CRYSTAL
      end

      it "allows a scheme from configuration in front of a fixed host" do
        expect_no_issues medium, <<-'CRYSTAL'
          HTTP::Client.get("#{scheme}://#{CONFIG.host}/#{params["id"]}")
          HTTP::Client.get("#{scheme}//api.example.com/#{params["id"]}")
          HTTP::Client.get("http#{suffix}://api.example.com/#{params["id"]}")
          CRYSTAL
      end

      it "allows a host followed by a query or a fragment" do
        expect_no_issues medium, <<-'CRYSTAL'
          HTTP::Client.get("https://api.example.com?id=#{params["id"]}")
          HTTP::Client.get("#{CONFIG.base_url}?id=#{params["id"]}")
          HTTP::Client.get("https://api.example.com#" + params["id"])
          CRYSTAL
      end

      it "allows a local path that starts with a slash" do
        expect_no_issues medium, <<-'CRYSTAL'
          path = "/images/#{params["id"]}.jpg"
          HTTP::Client.get("https://img.example.com#{path}")
          CRYSTAL
      end

      it "flags a local path that starts with request data" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          path = "#{params["id"]}/thumb.jpg"
          HTTP::Client.get("https://img.example.com#{path}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data directly after a host from configuration" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          API_URL = ENV["API_URL"]
          HTTP::Client.get("#{API_URL}#{params["path"]}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get("https://#{SUBDOMAIN}#{params["name"]}/")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data in the host after a scheme from configuration" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          HTTP::Client.get("#{scheme}://#{params["host"]}/")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get("#{scheme}//#{params["host"]}/")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data that a join puts behind the scheme" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          HTTP::Client.get(["#{scheme}:/", params["host"], "items"].join("/"))
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data at the start of the host and in the port" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          HTTP::Client.get("https://#{params["name"]}.example.com/")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get("https://api.example.com:#{params["port"]}/")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a number from request data in the host and in the port" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          port = params["port"].to_i
          HTTP::Client.get("http://127.0.0.1:#{port}/#{params["path"]}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get("http://127.0.0.1:#{params["port"].as_i}/#{params["path"]}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get("http://10.0.0.#{params["node"].to_i}/status?q=#{params["q"]}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}

          def fetch(port = nil)
            port ||= params["port"].to_i
            HTTP::Client.get("http://127.0.0.1:#{port}/#{params["path"]}")
                           # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a host held in a local that comes from request data" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          host = "api-#{params["name"]}.example.com"
          HTTP::Client.get("https://#{host}/items/#{id}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a host that a block takes from request data" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          base = String.build { |io| io << "https://" << params["host"] }
          HTTP::Client.get("#{base}/items/#{params["id"]}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}

          host = params["host"]
          root = String.build do |io|
            io << "https://"
            io << host
            io << "/v1"
          end
          HTTP::Client.get("#{root}/items/#{params["id"]}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}

          cached = cache.fetch("base") { params["base"] }
          HTTP::Client.get("#{cached}/items/#{params["id"]}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a host that a block builds without request data" do
        expect_no_issues medium, <<-'CRYSTAL'
          base = String.build { |io| io << "https://" << CONFIG.host }
          HTTP::Client.get("#{base}/items/#{params["id"]}")
          cached = cache.fetch("base") { CONFIG.base_url }
          HTTP::Client.get("#{cached}/items/#{params["id"]}")
          CRYSTAL
      end

      it "allows a host from a fixed table" do
        expect_no_issues medium, <<-'CRYSTAL'
          HTTP::Client.get("https://#{HOSTS[params["region"]]?}/items/#{params["id"]}")
          CRYSTAL
      end

      it "reads a local where it was assigned" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          name = params["name"]
          base = "https://#{name}"
          %w[a b].each do |name|
            HTTP::Client.get("#{base}/#{name}")
                           # ^^^^^^^^^^^^^^^^^ error: %{msg}
          end

          root = String.build { |io| io << "https://" << name }
          root = CONFIG.base_url if root.empty?
          %w[a b].each do |name|
            HTTP::Client.get("#{root}/#{name}/#{params["id"]}")
                           # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "stops at a constant or a local that holds itself" do
        expect_no_issues medium, <<-'CRYSTAL'
          API_URL = "#{API_URL}/v1"
          HTTP::Client.get("#{API_URL}/items/#{params["id"]}")
          base : String?
          base = "#{base}/v1"
          HTTP::Client.get("#{base}/items/#{params["id"]}")
          CRYSTAL
      end

      it "flags a host that is request data in one of its assignments" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          base = "https://api.example.com"
          base = params["base"] if params["base"]?
          HTTP::Client.get("#{base}/items/#{params["id"]}")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data assigned to an argument of the method" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          def fetch(base = nil)
            base ||= params["base"]
            HTTP::Client.get("#{base}/items/#{params["id"]}")
                           # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a routed parameter that is extended to a host" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          class Proxy
            @[ARTA::Get("/proxy")]
            def show(host : String)
              host += ".example.com"
              HTTP::Client.get("https://#{host}/items")
                             # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "allows a local that holds a fixed address in every branch" do
        expect_no_issues medium, <<-'CRYSTAL'
          if live?
            url = "https://api.example.com/items/#{params["id"]}"
          else
            url = "#{TEST_URL}/items/#{params["id"]}"
          end
          HTTP::Client.get(url)
          CRYSTAL
      end

      it "allows a routed host that is always replaced" do
        expect_no_issues medium, <<-'CRYSTAL'
          class Proxy
            @[ARTA::Get("/proxy")]
            def show(host : String)
              host = "api.example.com"
              HTTP::Client.get("https://#{host}/items/#{params["id"]}")
            end
          end
          CRYSTAL
      end

      it "flags a routed host that is replaced by itself, sometimes or later" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          class Proxy
            @[ARTA::Get("/a")]
            def itself(host : String)
              host = "#{host}.example.com"
              HTTP::Client.get("https://#{host}/items/#{params["id"]}")
                             # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end

            @[ARTA::Get("/b")]
            def sometimes(host : String)
              host = "api.example.com" if host.empty?
              HTTP::Client.get("https://#{host}/items/#{params["id"]}")
                             # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end

            @[ARTA::Get("/c")]
            def later(host : String)
              HTTP::Client.get("https://#{host}/items/#{params["id"]}")
                             # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              host = "api.example.com"
            end
          end
          CRYSTAL
      end

      it "flags a parsed text, because its host may be set later" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          HTTP::Client.get(URI.parse("#{API_URL}/items/#{params["id"]}"))
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          uri = URI.parse("https://api.example.com/items/#{params["id"]}")
          uri.host = params["host"]
          HTTP::Client.get(uri)
                         # ^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a value that is replaced earlier in the same list of statements" do
        expect_no_issues medium, <<-'CRYSTAL'
          class Proxy
            @[ARTA::Get("/proxy")]
            def show(id : String)
              id = "https://api.example.com/items/#{id}"
              HTTP::Client.get(id)
            rescue
              nil
            end

            @[ARTA::Get("/first")]
            def first(id : String)
              begin
                id = "https://api.example.com/items/#{id}"
                HTTP::Client.get(id)
              end
              log
            end

            @[ARTA::Get("/warm")]
            def warm(id : String)
              spawn do
                id = "https://api.example.com/items/#{id}"
                HTTP::Client.get(id)
              end
            end
          end

          params["ids"].split(",").each do |id|
            id = "https://api.example.com/items/#{id}"
            HTTP::Client.get(id)
          end
          CRYSTAL
      end

      it "flags a value that is replaced only in a branch or before an error" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          class Proxy
            @[ARTA::Get("/proxy")]
            def show(url : String)
              if url.size < 20
                log(url)
                url = "https://api.example.com/#{url}"
              end
              HTTP::Client.get(url)
                             # ^^^ error: %{msg}
            end

            @[ARTA::Get("/first")]
            def first(url : String)
              url = "https://api.example.com/#{url}"
              log(url)
            rescue
              HTTP::Client.get(url)
                             # ^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a value that is replaced by itself or after the call" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          class Proxy
            @[ARTA::Get("/proxy")]
            def show(url : String)
              url = url.strip
              HTTP::Client.get(url)
                             # ^^^ error: %{msg}
            end
          end

          params["urls"].split(",").each do |url|
            HTTP::Client.get(url)
                           # ^^^ error: %{msg}
            url = "https://api.example.com/#{url}"
          end
          CRYSTAL
      end

      it "flags a format whose host is an argument" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          HTTP::Client.get("https://%s/items" % params["host"])
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          base = "https://%s/v1" % params["host"]
          HTTP::Client.get("#{base}/items")
                         # ^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a format that gets the scheme, and one that follows an unknown start" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          HTTP::Client.get("%s://api.example.com/items" % params["scheme"])
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get(PROTOCOL + "%s/items" % params["host"])
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a host among several arguments of a format" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          HTTP::Client.get("https://%s/items/%s" % [params["host"], params["id"]])
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get(sprintf("https://%s/items/%s", params["host"], params["id"]))
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get("https://%s%s/items" % [API_HOST, params["suffix"]])
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get("https://%05d.example.com/items" % params["n"])
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a host in a format whose arguments have no known place" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          HTTP::Client.get("https://%{host}/items" % {host: params["host"]})
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get("https://%<host>s/items" % {host: params["host"]})
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get("https://%{host}/items/%{id}" % {id: "1", host: params["host"]})
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get("https://%{app}.%{host}%{path}" % {app: APP, path: "/items", host: params["host"]})
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get("https://%s/a%%20b" % params["host"])
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get("https://%2$s/items/%1$s" % ["1", params["host"]])
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          parts = [params["host"], "x"]
          HTTP::Client.get("https://%s/items/%s" % parts)
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a format whose host is fixed" do
        expect_no_issues medium, <<-CRYSTAL
          HTTP::Client.get("https://api.example.com/items/%s" % params["id"])
          HTTP::Client.get("https://api.example.com/items/%{id}" % {id: params["id"]})
          HTTP::Client.get("https://%s/items/%s" % [API_HOST, params["id"]])
          HTTP::Client.get("https://%s/items/%s" % [ENV["API_HOST"], params["id"]])
          HTTP::Client.get(sprintf("https://%s/items/%s", API_HOST, params["id"]))
          CRYSTAL
      end

      it "reports a host that may hold request data at medium confidence" do
        expect_no_issues subject, <<-'CRYSTAL'
          HTTP::Client.get("#{lookup(params["name"])}/items")
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', msg: may_msg
          HTTP::Client.get("#{lookup(params["name"])}/items")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}

          def fetch(params)
            HTTP::Client.get("#{params["base"]}/items")
                           # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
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

      it "does not count a check inside the block of the call" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          url = params["url"]
          HTTP::Client.get(url) { |response| puts "ok" if url.starts_with?("https://example.com/") }
                         # ^^^ error: %{msg}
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

    describe "the request line of a forward proxy" do
      it "reports the parsed request line at medium confidence" do
        code = <<-CRYSTAL
          def call(context)
            uri = URI.parse(context.request.resource)
            client = HTTP::Client.new(uri)
            client.exec(context.request)
          end
          CRYSTAL
        expect_no_issues subject, code
        medium.catch(Ameba::Source.new(code, "src/proxy.cr")).issues.map(&.message).should eq [msg]
      end

      it "reads the request line through a local and an instance variable" do
        expect_no_issues subject, <<-CRYSTAL
          def call(context)
            target = context.request.resource
            HTTP::Client.new(URI.parse(target))
          end

          def perform
            HTTP::Client.new URI.parse(@request.resource)
          end
          CRYSTAL
      end

      it "flags another part of the request" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def call(context)
            uri = URI.parse(context.request.query_params["target"])
            HTTP::Client.new(uri)
                           # ^^^ error: %{msg}
          end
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

    describe "a member of the parameters that the project declares as a number" do
      files = {"src/settings.cr" => "class Settings\n  property node : Int32\nend"}

      it "is reported, because the type of the parameters is not known" do
        expect_issue with_project(ServerSideRequestForgery.new, files), <<-'CRYSTAL', msg: msg
          HTTP::Client.get("http://10.0.0.#{params.node}/")
                         # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          HTTP::Client.get(params.node)
                         # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end
  end
end
