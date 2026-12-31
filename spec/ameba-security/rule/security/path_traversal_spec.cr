require "../../../spec_helper"

module Ameba::Rule::Security
  describe PathTraversal do
    msg = PathTraversal::MSG
    medium_msg = PathTraversal::MSG_MEDIUM
    check_msg = PathTraversal::MSG_CHECK
    may_msg = PathTraversal::MSG_MAY
    directory_msg = PathTraversal::MSG_DIRECTORY
    directory_may_msg = PathTraversal::MSG_DIRECTORY_MAY
    open_msg = PathTraversal::MSG_OPEN_ROOT
    medium_subject = PathTraversal.from_yaml("MinConfidence: Medium")
    low_subject = PathTraversal.from_yaml("MinConfidence: Low")
    subject = PathTraversal.new
    medium = PathTraversal.from_yaml("MinConfidence: Medium")
    extra = PathTraversal.from_yaml("ExtraSinks: [Storage.remove]")
    configured = PathTraversal.from_yaml("ExtraSanitizers: [Paths.clean]")
    helper = PathTraversal.from_yaml("ExtraSanitizers: [sanitize_filename]")
    bare = PathTraversal.from_yaml("ExtraSanitizers: [clean]")
    sourced = PathTraversal.from_yaml("ExtraSources: [current_params]")

    describe "request data reaching a sink" do
      it "flags a joined request value" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = File.read(File.join("public", env.params.url["name"]))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a request value held in a local" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          name = env.params.url["name"]
          path = File.join("public", name)
          x = File.delete(path)
            # ^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a value split from the request path" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          parts = env.request.path.split('/').select { |part| !part.empty? }
          path = File.join(parts)
          x = File.read(path)
            # ^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the path operator" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = File.read(Path["public"] / env.params.query["name"])
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an interpolated path" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          x = File.write("uploads/#{params["name"]}", data)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a concatenated path" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = File.read("public/" + params["name"])
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a direct request value" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = File.open(env.params.query["file"])
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a block parameter derived from the request" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          env.params.query["names"].split(",").each do |name|
            File.delete("tmp/#{name}")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a routed parameter that a multiple assignment keeps or passes on" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          class Files
            @[ARTA::Get("/a/{name}")]
            def show(name : String)
              name, original = "index.html", name
              File.read(original)
            # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end

            @[ARTA::Get("/b/{name}")]
            def split(name : String)
              name, format = normalize(name)
              File.read(name)
            # ^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a request value handed to the block of try" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          env.params.query["name"]?.try do |name|
            File.delete("tmp/#{name}")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "arguments named like request data" do
      it "reports a double splat argument one level lower" do
        expect_issue medium_subject, <<-CRYSTAL, may_msg: may_msg
          def load(**params)
            File.read(File.join("public", params["name"]))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
          end
          CRYSTAL
      end

      it "reports a splat argument the same way" do
        expect_issue medium_subject, <<-CRYSTAL, may_msg: may_msg
          def load(*params)
            File.read(File.join("public", params.first))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
          end
          CRYSTAL
      end
    end

    describe "sinks" do
      it "flags a directory call" do
        expect_issue subject, <<-CRYSTAL, directory_msg: directory_msg
          x = Dir.glob(File.join("data", params["pattern"]))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "flags a file utils call" do
        expect_issue subject, <<-'CRYSTAL', directory_msg: directory_msg
          x = FileUtils.rm_rf("data/#{params["id"]}")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "flags the second path of a rename" do
        expect_issue subject, <<-'CRYSTAL', directory_msg: directory_msg
          x = File.rename("data/a", "data/#{params["id"]}")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "flags a copy source and destination" do
        expect_issue subject, <<-CRYSTAL, directory_msg: directory_msg
          x = FileUtils.cp(params["from"], "data/b")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "flags send_file" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = send_file env, File.join("public", params["name"])
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the only argument of send_file" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = send_file File.join("public", params["name"])
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the first argument of send_file called on a context" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def show(context : HTTP::Server::Context)
            context.send_file(File.join("public", context.request.query_params["name"]), "text/plain")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "ignores send_file called on another value" do
        expect_no_issues subject, <<-CRYSTAL
          def show(context : HTTP::Server::Context, mailer : Mailer)
            mailer.send_file(context.request.query_params["name"])
          end
          CRYSTAL
      end

      it "ignores the data and type arguments of send_file" do
        expect_no_issues subject, <<-CRYSTAL
          send_file env, bytes, MIME.from_filename(params["name"])
          CRYSTAL
      end

      it "ignores the contents argument of a write" do
        expect_no_issues subject, <<-CRYSTAL
          File.write("data/log", params["body"])
          CRYSTAL
      end

      it "ignores a call with another receiver" do
        expect_no_issues subject, <<-CRYSTAL
          cache.delete(params["name"])
          CRYSTAL
      end

      it "ignores a request value that is not a path" do
        expect_no_issues subject, <<-CRYSTAL
          puts params["name"]
          CRYSTAL
      end

      it "flags a configured extra sink" do
        expect_issue extra, <<-CRYSTAL, msg: msg
          x = Storage.remove(params["name"])
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "existence and metadata checks" do
      it "reports an existence check with medium confidence" do
        expect_issue medium_subject, <<-CRYSTAL, check_msg: check_msg
          x = File.exists?(File.join("public", params["name"]))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{check_msg}
          CRYSTAL
      end

      it "reports a metadata call with medium confidence" do
        expect_issue medium_subject, <<-CRYSTAL, check_msg: check_msg
          x = File.size(File.join("public", params["name"]))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{check_msg}
          CRYSTAL
      end

      it "does not show a check by default" do
        expect_no_issues subject, <<-CRYSTAL
          x = File.exists?(File.join("public", params["name"]))
          CRYSTAL
      end

      it "keeps a read at high confidence" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = File.read(File.join("public", params["name"]))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "keeps send_file at high confidence" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          x = send_file env, File.join("public", params["name"])
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports each sink at its own level" do
        expect_issue medium_subject, <<-CRYSTAL, msg: msg, check_msg: check_msg
          def show(env)
            path = File.join("public", env.params.url["name"])
            x = File.exists?(path)
              # ^^^^^^^^^^^^^^^^^^ error: %{check_msg}
            File.read(path)
          # ^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "uploaded file names" do
      it "flags a multipart part file name" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          HTTP::FormData.parse(env.request) do |part|
            File.write("uploads/#{part.filename}", part.body.gets_to_end)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags the file name of an upload from the request" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          upload = env.params.files["image"]
          x = File.copy(upload.tempfile.path, File.join("uploads", upload.filename.to_s))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows the temp file of an upload" do
        expect_no_issues low_subject, <<-CRYSTAL
          upload = env.params.files["data"]
          File.read(upload.tempfile.path)
          path = upload.tempfile.path
          File.open(path) { |io| io.gets_to_end }
          CRYSTAL
      end

      it "allows the temp file of an upload under its older name" do
        expect_no_issues low_subject, <<-CRYSTAL
          upload = env.params.files["data"]
          File.delete(upload.tmpfile.path)
          CRYSTAL
      end

      it "allows the io of an upload" do
        expect_no_issues low_subject, <<-CRYSTAL
          upload = env.params.files["data"]
          File.open(upload.io.path) { |io| io.gets_to_end }
          CRYSTAL
      end

      it "reports a file name after other text at medium confidence" do
        expect_no_issues subject, <<-'CRYSTAL'
          upload = env.params.files["data"]
          name = "#{UUID.random}_#{upload.filename.to_s}"
          File.write(File.join("uploads", name), "x")
          CRYSTAL
        expect_issue medium_subject, <<-'CRYSTAL', msg: may_msg
          upload = env.params.files["data"]
          x = File.write("uploads/#{Time.utc.to_unix}-#{upload.filename.to_s}", "x")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "keeps the level for a file name at the start of a component" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          upload = env.params.files["data"]
          x = File.write("uploads/#{upload.filename.to_s}_#{UUID.random}", "x")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "ignores a file name on another value" do
        expect_no_issues subject, <<-'CRYSTAL'
          file = Dir.new("data")
          File.read("data/#{file.filename}")
          CRYSTAL
      end
    end

    describe "containment" do
      it "allows a base name" do
        expect_no_issues subject, <<-CRYSTAL
          File.read(File.join("public", File.basename(params["name"])))
          CRYSTAL
      end

      it "allows a base name of an upload" do
        expect_no_issues subject, <<-'CRYSTAL'
          HTTP::FormData.parse(env.request) do |part|
            File.write("uploads/#{File.basename(part.filename.to_s)}", part.body.gets_to_end)
          end
          CRYSTAL
      end

      it "allows an extension only" do
        expect_no_issues subject, <<-'CRYSTAL'
          File.write("uploads/file#{File.extname(params["name"])}", data)
          File.write("uploads/file#{Path[params["name"]].extension}", data)
          CRYSTAL
      end

      it "allows a path method base name" do
        expect_no_issues subject, <<-CRYSTAL
          File.read(File.join("public", Path[params["name"]].basename))
          File.read(File.join("public", Path[params["name"]].stem))
          CRYSTAL
      end

      it "allows a configured helper name" do
        expect_no_issues helper, <<-CRYSTAL
          File.read(File.join("public", sanitize_filename(params["name"])))
          CRYSTAL
      end

      it "allows a configured sanitiser" do
        expect_no_issues configured, <<-CRYSTAL
          File.read(File.join("public", Paths.clean(params["name"])))
          CRYSTAL
      end

      it "allows a configured sanitiser that hands its values to a block" do
        rule = PathTraversal.from_yaml("{ExtraSanitizers: [Allowed.map], MinConfidence: Medium}")
        expect_no_issues rule, <<-CRYSTAL
          Allowed.map(params["names"]) { |name| File.read(name) }
          CRYSTAL
      end

      it "allows a bare sanitiser name on a call with a receiver" do
        expect_no_issues bare, <<-CRYSTAL
          File.read(File.join("public", params["name"].clean))
          CRYSTAL
      end

      it "allows a number" do
        expect_no_issues subject, <<-'CRYSTAL'
          File.read("public/#{params["id"].to_i}.json")
          CRYSTAL
      end

      it "allows a parsed UUID" do
        expect_no_issues subject, <<-'CRYSTAL'
          File.read("public/#{UUID.new(params["id"])}.json")
          CRYSTAL
      end

      it "allows an expanded path checked against the root" do
        expect_no_issues subject, <<-CRYSTAL
          def serve(env)
            path = File.expand_path(env.params.url["name"], "public")
            raise "bad path" unless path.starts_with?("public/")
            File.read(path)
          end
          CRYSTAL
      end

      it "allows an expanded path checked against an expanded root" do
        expect_no_issues subject, <<-CRYSTAL
          def serve(env)
            root = File.expand_path("public").rchop('/')
            path = File.expand_path(env.params.url["name"], root)
            raise "invalid path" unless path.starts_with?(root + File::SEPARATOR)
            File.read(path)
          end
          CRYSTAL
      end

      it "does not take relative_to? for a containment check" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def serve(env)
            path = Path[env.params.url["name"]].expand("public")
            return unless path.relative_to?("public")
            File.read(path)
          # ^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows an expansion against the root folder" do
        expect_no_issues subject, <<-CRYSTAL
          def serve(env)
            path = File.expand_path(env.request.path, "/")
            File.read(File.join("public", path))
          end
          CRYSTAL
      end

      it "allows a path method expansion against the root folder" do
        expect_no_issues subject, <<-CRYSTAL
          def serve(env)
            path = Path.posix(env.request.path).expand("/")
            File.read(Path["public"].join(path).to_s)
          end
          CRYSTAL
      end

      it "allows a guard on parent segments" do
        expect_no_issues subject, <<-CRYSTAL
          def serve(env)
            name = env.params.url["name"]
            raise "bad name" if name.includes?("..")
            File.read(File.join("public", name))
          end
          CRYSTAL
      end

      it "does not accept an expand without a check" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def serve(env)
            path = File.expand_path(env.params.url["name"], "public")
            File.read(path)
          # ^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "allows constant paths" do
        expect_no_issues subject, <<-CRYSTAL
          File.read(File.join("public", "index.html"))
          CRYSTAL
      end

      it "allows paths from other data" do
        expect_no_issues subject, <<-CRYSTAL
          File.read(File.join("public", name))
          CRYSTAL
      end
    end

    describe "medium confidence" do
      it "is not shown by default" do
        expect_no_issues subject, <<-CRYSTAL
          def location(env)
            File.join("public", env.params.url["name"])
          end
          CRYSTAL
      end

      it "flags a path builder without a sink" do
        expect_issue medium, <<-CRYSTAL, medium_msg: medium_msg
          def location(env)
            File.join("public", env.params.url["name"])
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{medium_msg}
          end
          CRYSTAL
      end

      it "flags the path operator" do
        expect_issue medium, <<-CRYSTAL, medium_msg: medium_msg
          def location(env)
            Path["public"] / env.params.url["name"]
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{medium_msg}
          end
          CRYSTAL
      end

      it "ignores interpolated and concatenated strings" do
        expect_no_issues medium, <<-'CRYSTAL'
          def location(env)
            redirect = "/files/#{env.params.url["name"]}"
            redirect + "/" + env.params.url["name"]
          end
          CRYSTAL
      end

      it "flags an upload file name in a path" do
        expect_issue medium, <<-CRYSTAL, medium_msg: medium_msg
          def location(env)
            upload = env.params.files["file"]
            File.join("uploads", upload.filename.to_s)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{medium_msg}
          end
          CRYSTAL
      end

      it "reports only the outer builder" do
        expect_issue medium, <<-CRYSTAL, medium_msg: medium_msg
          def location(env)
            File.join("public", File.join("a", env.params.url["name"]))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{medium_msg}
          end
          CRYSTAL
      end

      it "ignores an interpolation without a separator" do
        expect_no_issues medium, <<-'CRYSTAL'
          def label(env)
            "name #{env.params.url["name"]}"
          end
          CRYSTAL
      end

      it "ignores a builder when the method has a sink" do
        expect_no_issues medium, <<-CRYSTAL
          def serve(env)
            other = File.join("public", env.params.url["name"])
            File.read("public/index.html")
            other
          end
          CRYSTAL
      end

      it "ignores a builder with a base name" do
        expect_no_issues medium, <<-CRYSTAL
          def location(env)
            File.join("public", File.basename(env.params.url["name"]))
          end
          CRYSTAL
      end

      it "ignores a contained builder" do
        expect_no_issues medium, <<-CRYSTAL
          def location(env)
            path = File.join("public", env.params.url["name"])
            File.expand_path(path).starts_with?("public/")
            path
          end
          CRYSTAL
      end

      it "ignores division" do
        expect_no_issues medium, <<-CRYSTAL
          def ratio(env)
            env.params.url["total"] / 2
          end
          CRYSTAL
      end
    end

    describe "scope" do
      it "skips spec files" do
        expect_no_issues subject, <<-CRYSTAL, path: "src/files_spec.cr"
          File.read(params["name"])
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues subject, <<-CRYSTAL
          {% for name in names %}
            File.read(params["name"])
          {% end %}
          CRYSTAL
      end

      it "checks containment per route block" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          get "/a" do |env|
            path = File.expand_path(env.params.url["name"], "public")
            raise "bad" unless path.starts_with?("public/")
            File.read(path)
          end

          get "/b" do |env|
            File.read(File.join("public", env.params.url["name"]))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "request sources" do
      it "flags a routed parameter" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          @[AC::Route::GET("/files/:name")]
          def show(name : String)
            File.read(File.join("public", name))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a routed parameter that has no type" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          @[ARTA::Post("/files")]
          def create(name)
            File.write(File.join("public", name), "x")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not flag a numeric routed parameter" do
        expect_no_issues medium_subject, <<-CRYSTAL
          @[AC::Route::GET("/files/:id")]
          def show(id : Int32)
            File.read(File.join("public", id.to_s))
          end
          CRYSTAL
      end

      it "flags a path parameter that an action class declares in its route" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          class Reports::Show < ApiAction
            param format : String = "csv"

            get "/reports/:report_name" do
              send_data File.read("reports/#{report_name}.#{format}")
                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "does not flag a numeric parameter of an action class" do
        expect_no_issues medium_subject, <<-'CRYSTAL'
          class Reports::Show < ApiAction
            param page : Int32 = 1

            get "/reports" do
              send_data File.read("reports/#{page}")
            end
          end
          CRYSTAL
      end

      it "does not flag a parameter of a def without a route annotation at high confidence" do
        expect_no_issues subject, <<-CRYSTAL
          def show(name : String)
            File.read(File.join("public", name))
          end
          CRYSTAL
      end

      it "flags a value from ExtraSources" do
        expect_issue sourced, <<-CRYSTAL, msg: msg
          x = File.read(File.join("public", current_params["name"]))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not treat the value as request data without ExtraSources" do
        expect_no_issues subject, <<-CRYSTAL
          x = File.read(File.join("public", current_params["name"]))
          CRYSTAL
      end
    end

    describe "more sinks" do
      it "flags a listing opened as a directory" do
        expect_issue subject, <<-CRYSTAL, directory_msg: directory_msg
          x = Dir.new(File.join("data", params["name"]))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "flags the link name of a symlink" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          x = File.symlink("/srv/data", "data/#{params["name"]}")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the destination of a hard link" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          x = File.link("data/a", "data/#{params["name"]}")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a folder creation" do
        expect_issue subject, <<-'CRYSTAL', directory_msg: directory_msg
          x = Dir.mkdir_p("data/#{params["name"]}")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "flags a link made by file utils" do
        expect_issue subject, <<-'CRYSTAL', directory_msg: directory_msg
          x = FileUtils.ln_s("data/a", "data/#{params["name"]}")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "flags a permission change" do
        expect_issue subject, <<-'CRYSTAL', directory_msg: directory_msg
          x = File.chmod("data/#{params["name"]}", 0o644)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "flags a file opened for writing" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          x = File.open("data/#{params["name"]}", "w")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a path given by name" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          x = File.read(filename: "data/#{params["name"]}")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an array of paths" do
        expect_issue subject, <<-'CRYSTAL', msg: msg
          x = FileUtils.rm(["data/a", "data/#{params["name"]}"])
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags the time change of a file" do
        expect_issue subject, <<-'CRYSTAL', directory_msg: directory_msg
          x = File.utime(time, time, "data/#{params["name"]}")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "does not flag the time arguments" do
        expect_no_issues subject, <<-CRYSTAL
          x = File.utime(params["time"], time, "data/index")
          CRYSTAL
      end

      it "ignores a call of a look-alike receiver" do
        expect_no_issues subject, <<-CRYSTAL
          Other::File.read(params["name"])
          Other::Dir.children(params["name"])
          store.read(params["name"])
          CRYSTAL
      end

      it "ignores a mode argument" do
        expect_no_issues subject, <<-CRYSTAL
          x = Dir.mkdir("data/index", params["mode"].to_i)
          CRYSTAL
      end
    end

    describe "more existence and metadata checks" do
      it "reports a directory check with medium confidence" do
        expect_issue medium_subject, <<-'CRYSTAL', check_msg: check_msg
          x = File.directory?("data/#{params["name"]}")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{check_msg}
          CRYSTAL
      end

      it "reports a permission test with medium confidence" do
        expect_issue medium_subject, <<-'CRYSTAL', check_msg: check_msg
          x = File.readable?("data/#{params["name"]}")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{check_msg}
          CRYSTAL
      end

      it "reports a folder test with medium confidence" do
        expect_issue medium_subject, <<-'CRYSTAL', check_msg: check_msg
          x = Dir.exists?("data/#{params["name"]}")
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{check_msg}
          CRYSTAL
      end

      it "does not show a directory check by default" do
        expect_no_issues subject, <<-'CRYSTAL'
          x = File.directory?("data/#{params["name"]}")
          CRYSTAL
      end
    end

    describe "base names" do
      it "accepts a base name for a call on one file" do
        expect_no_issues subject, <<-CRYSTAL
          File.delete(File.join("data", File.basename(params["name"])))
          CRYSTAL
      end

      it "accepts a base name for a write" do
        expect_no_issues subject, <<-CRYSTAL
          File.write(File.join("data", File.basename(params["name"])), body)
          CRYSTAL
      end

      it "does not accept a base name for a tree removal" do
        expect_issue subject, <<-CRYSTAL, directory_msg: directory_msg
          x = FileUtils.rm_rf(File.join("data", File.basename(params["name"])))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "does not accept a base name for a folder listing" do
        expect_issue subject, <<-CRYSTAL, directory_msg: directory_msg
          x = Dir.children(File.join("data", File.basename(params["name"])))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "does not accept a path method base name for a folder removal" do
        expect_issue subject, <<-CRYSTAL, directory_msg: directory_msg
          x = Dir.delete(File.join("data", Path[params["name"]].basename))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "still accepts an extension only for a tree call" do
        expect_no_issues subject, <<-'CRYSTAL'
          FileUtils.rm_rf("data/item#{File.extname(params["name"])}")
          CRYSTAL
      end

      it "accepts a configured sanitiser for a tree call" do
        expect_no_issues configured, <<-CRYSTAL
          FileUtils.rm_rf(File.join("data", Paths.clean(params["name"])))
          CRYSTAL
      end

      it "keeps the built-in sanitizers beside a configured one" do
        expect_no_issues configured, <<-CRYSTAL
          File.delete(File.join("data", File.basename(params["name"])))
          CRYSTAL
      end

      it "does not accept a configured base name for a tree call" do
        rule = PathTraversal.from_yaml("ExtraSanitizers: ['#basename']")
        expect_issue rule, <<-CRYSTAL, directory_msg: directory_msg
          x = FileUtils.rm_rf(File.join("data", File.basename(params["name"])))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end

      it "does not accept a base name written with a leading `::` for a tree call" do
        rule = PathTraversal.from_yaml("ExtraSanitizers: ['::File.basename']")
        expect_issue rule, <<-CRYSTAL, directory_msg: directory_msg
          x = FileUtils.rm_rf(File.join("data", File.basename(params["name"])))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_msg}
          CRYSTAL
      end
    end

    describe "value checks" do
      it "lowers a value that is checked before the call" do
        expect_no_issues subject, <<-CRYSTAL
          def serve(env)
            name = env.params.url["name"]
            raise "bad name" if name.includes?("..")
            File.read(File.join("public", name))
          end
          CRYSTAL
      end

      it "shows a checked value at medium confidence" do
        expect_issue medium_subject, <<-CRYSTAL, may_msg: may_msg
          def serve(env)
            name = env.params.url["name"]
            raise "bad name" if name.includes?("..")
            File.read(File.join("public", name))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
          end
          CRYSTAL
      end

      it "does not count a check that follows the call" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def serve(env)
            name = env.params.url["name"]
            File.read(File.join("public", name))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            raise "bad name" if name.includes?("..")
          end
          CRYSTAL
      end

      it "counts a check that guards the call after it" do
        expect_issue medium_subject, <<-CRYSTAL, may_msg: may_msg
          def serve(env)
            name = env.params.url["name"]
            File.read(File.join("public", name)) if name.starts_with?("pub/")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
          end
          CRYSTAL
      end

      it "does not count a check inside the call" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def serve(env)
            name = env.params.url["name"]
            File.read(name.in?(ALLOWED) ? name : "index.html")
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not count a check on an unrelated value" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def serve(other)
            expanded = File.expand_path(other)
            puts "ok" if expanded.starts_with?("/")
            File.read(params["name"])
          # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not count a parent segment literal that is not tested" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def serve
            marker = ".."
            puts marker
            File.read(File.join("public", params["name"]))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "counts a check on an expansion of the value" do
        expect_issue medium_subject, <<-CRYSTAL, may_msg: may_msg
          def serve
            name = params["name"]
            return unless File.expand_path(name, "public").starts_with?("public/")
            File.read(File.join("public", name))
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
          end
          CRYSTAL
      end

      it "does not accept an expansion against the root as the whole path" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def serve(env)
            path = File.expand_path(env.request.path, "/")
            File.read(path)
          # ^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "path checks without a separator" do
      it "flags an expanded path compared with an expanded root" do
        expect_issue subject, <<-CRYSTAL, open_msg: open_msg
          def inside?(path, dir)
            root = File.expand_path(dir)
            File.expand_path(path).starts_with?(root)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{open_msg}
          end
          CRYSTAL
      end

      it "flags a check against an expansion" do
        expect_issue subject, <<-CRYSTAL, open_msg: open_msg
          def resolve(name)
            path = File.real_path(File.join(@root, name))
            raise "outside" unless path.starts_with?(File.real_path(@root))
                                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{open_msg}
            path
          end
          CRYSTAL
      end

      it "flags an absolute literal root" do
        expect_issue subject, <<-CRYSTAL, open_msg: open_msg
          def resolve(name)
            path = File.expand_path(name, "/srv/files")
            return unless path.starts_with?("/srv/files")
                        # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{open_msg}
            path
          end
          CRYSTAL
      end

      it "flags a root held in a constant" do
        expect_issue subject, <<-CRYSTAL, open_msg: open_msg
          ROOT = File.expand_path("public")

          def resolve(name)
            File.expand_path(name, ROOT).starts_with?(ROOT)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{open_msg}
          end
          CRYSTAL
      end

      it "flags a root that another method of the type assigns" do
        expect_issue subject, <<-CRYSTAL, open_msg: open_msg
          class Policy
            def initialize(dir : String)
              @base = File.join(File.expand_path(dir), "files")
            end

            def allowed?(path : String) : Bool
              File.expand_path(path).starts_with?(@base)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{open_msg}
            end
          end
          CRYSTAL
      end

      it "flags expanded paths compared as text" do
        expect_issue subject, <<-CRYSTAL, open_msg: open_msg
          def resolve(base, name)
            root = Path[base].expand
            path = Path[name].expand(base: root)
            return unless path.to_s.starts_with?(root.to_s)
                        # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{open_msg}
            path
          end
          CRYSTAL
      end

      it "keeps request data that only such a check guards" do
        expect_issue subject, <<-CRYSTAL, open_msg: open_msg, msg: msg
          def serve(env)
            root = File.expand_path("public")
            path = File.expand_path(env.params.url["name"], root)
            raise "bad path" unless path.starts_with?(root)
                                  # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{open_msg}
            File.read(path)
          # ^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports a check combined with another condition at medium confidence" do
        expect_issue medium_subject, <<-CRYSTAL, open_msg: open_msg
          def resolve(dir, name)
            root = File.expand_path(dir)
            path = File.expand_path(name, root)
            return unless path.starts_with?(root) && !name.includes?("..")
                        # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{open_msg}
            path
          end
          CRYSTAL
      end

      it "does not show a check combined with another condition by default" do
        expect_no_issues subject, <<-CRYSTAL
          def resolve(dir, name)
            root = File.expand_path(dir)
            path = File.expand_path(name, root)
            return unless path.starts_with?(root) && !name.includes?("..")
            path
          end
          CRYSTAL
      end

      it "allows a root followed by a separator" do
        expect_no_issues subject, <<-'CRYSTAL'
          def resolve(dir, name)
            root = File.expand_path(dir)
            path = File.expand_path(name, root)
            return unless path.starts_with?(root + File::SEPARATOR)
            return unless path.starts_with?("#{root}/")
            return unless path.starts_with?(File.join(root, ""))
            return unless path.starts_with?("/srv/files/")
            path
          end
          CRYSTAL
      end

      it "allows a root of unknown form" do
        expect_no_issues subject, <<-CRYSTAL
          def resolve(root, name)
            path = File.expand_path(name, root)
            return unless path.starts_with?(root)
            return unless path.starts_with?(@root)
            return unless path.starts_with?(Settings.root)
            path
          end
          CRYSTAL
      end

      it "allows a prefix check on a value that is not an expanded path" do
        expect_no_issues subject, <<-CRYSTAL
          def resolve(name)
            root = File.expand_path("public")
            return unless name.starts_with?(root)
            return unless normalize(name).starts_with?("/srv/files")
            name
          end
          CRYSTAL
      end
    end

    describe "indirect values" do
      it "reports a value that passed through a project method at medium confidence" do
        expect_issue medium_subject, <<-CRYSTAL, may_msg: may_msg
          x = File.read(layout.file_for(params["name"]))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
          CRYSTAL
      end

      it "does not show an indirect value by default" do
        expect_no_issues subject, <<-CRYSTAL
          x = File.read(layout.file_for(params["name"]))
          CRYSTAL
      end

      it "does not follow a lookup by a request key" do
        expect_no_issues subject, <<-CRYSTAL
          x = File.read(FILES[params["name"]])
          CRYSTAL
      end

      it "reports an indirect value in a folder call one level lower" do
        expect_issue medium_subject, <<-CRYSTAL, directory_may_msg: directory_may_msg
          x = FileUtils.rm_rf(layout.folder_for(params["name"]))
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{directory_may_msg}
          CRYSTAL
      end
    end

    describe "request data under a parameters name" do
      it "reports the accessor of the framework without receiver" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          def show
            File.read(params["file"])
          # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not report an argument called params at the default level" do
        expect_no_issues subject, <<-CRYSTAL
          def show(params)
            File.read(params["file"])
          end
          CRYSTAL
      end

      it "reports an argument called params one level lower" do
        expect_issue medium_subject, <<-CRYSTAL, msg: may_msg
          def show(params)
            File.read(params["file"])
          # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "members the type defines itself" do
      it "reports nothing for a path read from a method the class defines itself" do
        expect_no_issues low_subject, <<-CRYSTAL
          class Config
            def sources
              files.map do |path|
                Source.new(File.read(path), path)
              end
            end

            def files
              Dir.glob(globs)
            end
          end
          CRYSTAL
      end

      it "reports the same shape in a class without that method" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          class Config
            def sources
              files.map do |path|
                Source.new(File.read(path), path)
                         # ^^^^^^^^^^^^^^^ error: %{msg}
              end
            end
          end
          CRYSTAL
      end

      it "does not read a list accessor named params as request data" do
        expect_no_issues low_subject, <<-CRYSTAL
          class Tool
            getter params : Array(String)

            def initialize(@params)
            end

            def run
              File.read(params[0])
            end
          end
          CRYSTAL
      end

      it "does not read a list accessor named files as request data" do
        expect_no_issues low_subject, <<-CRYSTAL
          class Bundle
            getter files : Array(String)

            def initialize(@files)
            end

            def run
              File.read(files.first)
            end
          end
          CRYSTAL
      end

      it "does not read an accessor of another request type as request data" do
        expect_no_issues low_subject, <<-CRYSTAL
          class Job
            getter request : Job::Request

            def initialize(@request)
            end

            def run
              File.read(request.path)
            end
          end
          CRYSTAL
      end

      it "follows an accessor to the request data that the class assigns" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          class Handler
            getter params : HTTP::Params

            def initialize(context : HTTP::Server::Context)
              @params = context.request.query_params
              File.read(params["file"])
            # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "does not report a method called params at the default level" do
        expect_no_issues subject, <<-CRYSTAL
          class Tool
            def params
            end

            def run
              File.read(params["file"])
            end
          end
          CRYSTAL
      end

      it "reports a method called params one level lower" do
        expect_issue medium_subject, <<-CRYSTAL, may_msg: may_msg
          class Tool
            def params
            end

            def run
              File.read(params["file"])
            # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
            end
          end
          CRYSTAL
      end

      it "does not read a method called params that returns a list" do
        expect_no_issues low_subject, <<-CRYSTAL
          class Tool
            def params : Array(String)
            end

            def run
              File.read(params[0])
            end
          end
          CRYSTAL
      end

      it "keeps a method called request that returns a request direct" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          class Tool
            def request : HTTP::Request
            end

            def run
              File.read(request.path)
            # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "keeps an untyped method called request direct" do
        expect_issue subject, <<-CRYSTAL, msg: msg
          class Tool
            def request
            end

            def run
              File.read(request.path)
            # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "reports nothing for a path read from a method of a module body" do
        expect_no_issues low_subject, <<-CRYSTAL
          module Tool
            def files
              Dir.glob(globs)
            end

            def run
              File.read(files.first)
            end
          end
          CRYSTAL
      end

      it "reports one level lower for a route block argument called params" do
        expect_issue medium_subject, <<-CRYSTAL, may_msg: may_msg
          get "/files/:name" do |context, params|
            File.read(params["name"])
          # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{may_msg}
          end
          CRYSTAL
      end
    end

    describe "a member of the parameters that the project declares as a number" do
      files = {"src/settings.cr" => "class Settings\n  property level : Int32\nend"}

      it "is reported, because a path is text" do
        expect_issue with_project(PathTraversal.new, files), <<-CRYSTAL, msg: msg
          text = File.read(params.level)
               # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end
  end
end
