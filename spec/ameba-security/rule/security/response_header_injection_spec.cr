require "../../../spec_helper"

module Ameba::Rule::Security
  describe ResponseHeaderInjection do
    high = ResponseHeaderInjection::MSG_HIGH
    medium_msg = ResponseHeaderInjection::MSG_MEDIUM
    low_msg = ResponseHeaderInjection::MSG_LOW
    indirect_msg = ResponseHeaderInjection::MSG_INDIRECT
    checked_msg = ResponseHeaderInjection::MSG_CHECKED
    subject = ResponseHeaderInjection.new
    medium = ResponseHeaderInjection.from_yaml("MinConfidence: Medium")
    low = ResponseHeaderInjection.from_yaml("MinConfidence: Low")
    custom_headers = ResponseHeaderInjection.from_yaml("Headers: [X-Download-Name]")
    sanitizers = ResponseHeaderInjection.from_yaml("Sanitizers: [Names.clean]")
    extra_sources = ResponseHeaderInjection.from_yaml("ExtraSources: [current_params]")

    describe "request data in a sensitive header" do
      it "reports Content-Disposition built from a parameter at medium confidence" do
        expect_no_issues subject, <<-'CRYSTAL'
          env.response.headers["Content-Disposition"] = "attachment; filename=\"#{env.params.query["name"]}\""
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', msg: high % "Content-Disposition"
          env.response.headers["Content-Disposition"] = "attachment; filename=\"#{env.params.query["name"]}\""
                                                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a cookie header built from a parameter" do
        expect_issue subject, <<-'CRYSTAL', msg: high % "Set-Cookie"
          env.response.headers["Set-Cookie"] = "theme=#{env.params.query["theme"]}; Path=/"
                                             # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a cookie header that a cookie object writes" do
        expect_no_issues low, <<-CRYSTAL
          cookie = HTTP::Cookie.new("theme", env.params.query["theme"])
          env.response.headers["Set-Cookie"] = cookie.to_set_cookie_header
          CRYSTAL
      end

      it "flags a content type taken from the request" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Content-Type"
          env.response.content_type = env.params.query["type"]
                                    # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a header added with add" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Refresh"
          context.response.headers.add("Refresh", params["to"])
                                                # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a header name written with other case" do
        expect_issue subject, <<-CRYSTAL, msg: high % "content-type"
          response.headers["content-type"] = params["type"]
                                           # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a header name held in a constant" do
        expect_issue subject, <<-CRYSTAL, msg: high % "X-Sendfile"
          SENDFILE = "X-Sendfile"
          response.headers[SENDFILE] = params["file"]
                                     # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "follows a local that holds the value" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Content-Type"
          def show(env)
            type = env.params.query["type"]
            env.response.content_type = type
                                      # ^^^^ error: #{high % "Content-Type"}
          end
          CRYSTAL
      end

      it "flags a routed parameter" do
        expect_issue medium, <<-'CRYSTAL', msg: high % "Content-Disposition"
          @[ARTA::Get("/download")]
          def download(name : String)
            response.headers["Content-Disposition"] = "attachment; filename=#{name}"
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags an extra source" do
        expect_issue extra_sources, <<-CRYSTAL, msg: high % "Content-Type"
          response.content_type = current_params["type"]
                                # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a header named in the Headers property" do
        expect_issue custom_headers, <<-CRYSTAL, msg: high % "X-Download-Name"
          response.headers["X-Download-Name"] = params["name"]
                                              # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "safe values" do
      it "allows literals and constants" do
        expect_no_issues subject, <<-'CRYSTAL'
          NAME = "report.csv"
          response.content_type = "text/csv"
          response.headers["Content-Disposition"] = "attachment; filename=\"#{NAME}\""
          CRYSTAL
      end

      it "allows an encoded name" do
        expect_no_issues subject, <<-'CRYSTAL'
          name = URI.encode_path_segment(params["name"])
          response.headers["Content-Disposition"] = "attachment; filename*=UTF-8''#{name}"
          response.headers["Content-Disposition"] = "attachment; filename=#{URI.encode_www_form(params["name"])}"
          CRYSTAL
      end

      it "allows a content type from the file name" do
        expect_no_issues subject, <<-CRYSTAL
          response.content_type = MIME.from_filename(params["file"])
          response.content_type = MIME.from_extension(params["ext"])
          response.content_type = MIME.from_filename?(params["file"]).to_s
          CRYSTAL
      end

      it "does not accept a MIME lookup for other headers" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Refresh"
          response.headers["Refresh"] = MIME.from_filename(params["file"])
                                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "lowers a value that is checked before the write to medium" do
        expect_no_issues subject, <<-CRYSTAL
          def show(env)
            type = env.params.query["type"]
            return unless type.in?(ALLOWED_TYPES)
            env.response.content_type = type
          end
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: checked_msg % "Content-Type"
          def show(env)
            type = env.params.query["type"]
            return unless type.in?(ALLOWED_TYPES)
            env.response.content_type = type
                                      # ^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores a check inside the write" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Content-Type"
          def show(env)
            type = env.params.query["type"]
            env.response.content_type = type.in?(ALLOWED_TYPES) ? type : "text/plain"
                                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores a check that comes after the write" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Content-Type"
          def show(env)
            type = env.params.query["type"]
            env.response.content_type = type
                                      # ^^^^ error: %{msg}
            type.in?(ALLOWED_TYPES)
          end
          CRYSTAL
      end

      it "allows a custom encoder" do
        expect_no_issues sanitizers, <<-CRYSTAL
          response.content_type = Names.clean(params["type"])
          CRYSTAL
      end

      it "keeps the MIME lookups for the content type next to a custom list" do
        expect_no_issues sanitizers, <<-CRYSTAL
          response.content_type = MIME.from_filename(params["file"])
          CRYSTAL
      end

      it "does not accept an encoder that the custom list leaves out, also for the content type" do
        expect_issue sanitizers, <<-CRYSTAL, msg: high % "Content-Type"
          response.content_type = URI.encode_path(params["type"])
                                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows numbers made from request data" do
        expect_no_issues subject, <<-CRYSTAL
          response.headers["Refresh"] = params["delay"].to_i
          CRYSTAL
      end
    end

    describe "forms of the write" do
      it "flags merge! with a hash literal" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Content-Type"
          response.headers.merge!({"Content-Type" => params["type"]})
                                                   # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags merge! with a named tuple literal" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Refresh"
          response.headers.merge!({"Refresh": params["to"]})
                                            # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a write through a local that holds the headers" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Content-Type"
          def show(env)
            headers = env.response.headers
            headers["Content-Type"] = env.params.query["type"]
                                    # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags add?" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Refresh"
          response.headers.add?("Refresh", params["to"])
                                         # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not know set, which HTTP::Headers does not have" do
        expect_no_issues low, <<-CRYSTAL
          response.headers.set("Content-Type", params["type"])
          CRYSTAL
      end

      it "finds a response by its position in a route" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Content-Type"
          get "/file" do |ctx|
            ctx.response.content_type = ctx.params.query["type"]
                                      # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "finds a response by its declared type" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Content-Type"
          def send(res : HTTP::Server::Response)
            res.content_type = params["type"]
                             # ^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports a value that went through a call the rule cannot see into one level lower" do
        expect_no_issues subject, <<-CRYSTAL
          response.content_type = known_type(params["type"])
          CRYSTAL

        expect_issue medium, <<-CRYSTAL, msg: indirect_msg % "Content-Type"
          response.content_type = known_type(params["type"])
                                # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "headers owned by other rules" do
      it "ignores Location" do
        expect_no_issues low, <<-CRYSTAL
          response.headers["Location"] = params["next"]
          CRYSTAL
      end

      it "ignores Access-Control headers" do
        expect_no_issues low, <<-CRYSTAL
          response.headers["Access-Control-Allow-Origin"] = request.headers["Origin"]
          CRYSTAL
      end
    end

    describe "other receivers" do
      it "ignores headers of an outgoing request" do
        expect_no_issues low, <<-CRYSTAL
          client.headers["Content-Type"] = params["type"]
          request.headers["Content-Disposition"] = params["name"]
          CRYSTAL
      end

      it "ignores a header name that is not a literal" do
        expect_no_issues low, <<-CRYSTAL
          response.headers[params["name"]] = params["value"]
          CRYSTAL
      end
    end

    describe "file name in Content-Disposition at medium" do
      it "flags a name of unknown origin" do
        expect_issue medium, <<-'CRYSTAL', msg: medium_msg
          def send(response, file)
            response.headers["Content-Disposition"] = "attachment; filename=\"#{file.name}\""
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a concatenation" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          def send(response, file)
            response.headers["Content-Disposition"] = "attachment; filename=" + file.name
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "is not shown by default" do
        expect_no_issues subject, <<-'CRYSTAL'
          def send(response, file)
            response.headers["Content-Disposition"] = "attachment; filename=\"#{file.name}\""
          end
          CRYSTAL
      end

      it "allows an encoded name" do
        expect_no_issues medium, <<-'CRYSTAL'
          def send(response, file)
            response.headers["Content-Disposition"] = "attachment; filename=#{URI.encode_path_segment(file.name)}"
          end
          CRYSTAL
      end

      it "allows a constant name" do
        expect_no_issues medium, <<-'CRYSTAL'
          def send(response)
            name = "report.csv"
            response.headers["Content-Disposition"] = "attachment; filename=#{name}"
          end
          CRYSTAL
      end

      it "does not trust a time name that is not a Time constructor" do
        expect_issue medium, <<-'CRYSTAL', msg: medium_msg
          def send(response, file)
            stamp = Cache::Time.stamp
            response.headers["Content-Disposition"] = "attachment; filename=#{stamp}.csv"
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not trust a variable because of its name" do
        expect_issue medium, <<-'CRYSTAL', msg: medium_msg
          def send(response, file)
            time = file.label
            response.headers["Content-Disposition"] = "attachment; filename=#{time}.csv"
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows a name made from time or numbers" do
        expect_no_issues medium, <<-'CRYSTAL'
          def send(response, env)
            period = env.params.query.fetch("period", "1").to_i
            period = 1 if period < 1
            stamp = Time.local.to_s("%Y%m%d")
            response.headers["Content-Disposition"] = "attachment; filename=export-#{stamp}-#{period.to_i}-#{Time.utc.to_unix}.csv"
          end
          CRYSTAL
      end

      it "does not flag a plain value" do
        expect_no_issues medium, <<-CRYSTAL
          def send(response, disposition)
            response.headers["Content-Disposition"] = disposition
          end
          CRYSTAL
      end
    end

    describe "request data in other headers at low" do
      it "flags the value" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          response.headers["X-Request-Name"] = params["name"]
                                             # ^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "is not shown at medium" do
        expect_no_issues medium, <<-CRYSTAL
          response.headers["X-Request-Name"] = params["name"]
          CRYSTAL
      end
    end

    describe "files that are skipped" do
      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/thing_spec.cr"
          response.content_type = params["type"]
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          macro set_type
            response.content_type = params["type"]
          end
          CRYSTAL
      end
    end

    describe "request data under a parameters name" do
      it "reports the accessor of the framework without receiver" do
        expect_issue subject, <<-CRYSTAL, msg: high % "Content-Type"
          def show
            response.content_type = params["type"]
                                  # ^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not report an argument called params at the default level" do
        expect_no_issues subject, <<-CRYSTAL
          def show(params)
            response.content_type = params["type"]
          end
          CRYSTAL
      end

      it "reports an argument called params one level lower" do
        expect_issue medium, <<-CRYSTAL, msg: indirect_msg % "Content-Type"
          def show(params)
            response.content_type = params["type"]
                                  # ^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "a member of the parameters that the project declares as a number" do
      files = {"src/task.cr" => "class Settings\n  property weight : Int32\nend"}

      it "is reported, because the type of the parameters is not known" do
        expect_issue with_project(ResponseHeaderInjection.from_yaml("MinConfidence: Medium"), files), <<-'CRYSTAL', msg: high % "Content-Disposition"
          env.response.headers["Content-Disposition"] = "attachment; filename=#{params.weight}.csv"
                                                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end
  end
end
