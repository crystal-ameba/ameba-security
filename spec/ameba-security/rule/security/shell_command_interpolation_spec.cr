require "../../../spec_helper"

module Ameba::Rule::Security
  describe ShellCommandInterpolation do
    msg = ShellCommandInterpolation::MSG
    request_msg = ShellCommandInterpolation::MSG_REQUEST
    subject = ShellCommandInterpolation.new
    medium = ShellCommandInterpolation.from_yaml("MinConfidence: Medium")
    low = ShellCommandInterpolation.from_yaml("MinConfidence: Low")
    extra = ShellCommandInterpolation.from_yaml("{MinConfidence: Medium, ExtraSinks: [Runner.exec, execute, '#start']}")
    sanitized = ShellCommandInterpolation.from_yaml("{MinConfidence: Medium, ExtraSanitizers: [Shell.escape]}")
    name_sanitized = ShellCommandInterpolation.from_yaml("{MinConfidence: Medium, ExtraSanitizers: ['#shell_escape']}")
    bare_sanitized = ShellCommandInterpolation.from_yaml("{MinConfidence: Medium, ExtraSanitizers: [shell_escape]}")
    sourced = ShellCommandInterpolation.from_yaml("ExtraSources: [current_params, Input.value]")

    describe "backtick sinks" do
      it "flags interpolated backtick commands" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          x = `ls #{dir}`
            # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows literal backtick commands" do
        expect_no_issues medium, <<-CRYSTAL
          x = `ls -la`
          CRYSTAL
      end
    end

    describe "system" do
      it "flags an interpolated command" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          system("git clone #{url}")
               # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an interpolated command with an args array" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          system("git clone #{url}", ["--depth", "1"])
               # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a command passed as a named argument" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          system(command: "git clone #{url}")
                        # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a concatenated command" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          system("git clone " + url)
               # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a longer concatenation once" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          system("git " + "clone " + url + " dir")
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows literal commands" do
        expect_no_issues medium, <<-CRYSTAL
          system("git status")
          CRYSTAL
      end

      it "allows literal concatenation" do
        expect_no_issues medium, <<-CRYSTAL
          system("git " + "status")
          CRYSTAL
      end

      it "ignores calls with a receiver" do
        expect_no_issues medium, <<-'CRYSTAL'
          other.system("git #{url}")
          CRYSTAL
      end
    end

    describe "Process with a shell" do
      it "flags Process.run with shell: true" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.run("git clone #{url}", shell: true)
                    # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags Process.new with shell: true" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.new("git clone #{url}", shell: true)
                    # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags Process.exec with shell: true" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.exec("git clone #{url}", shell: true)
                     # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a command passed as a named argument" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.run(command: "git #{url}", shell: true)
                             # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a global constant receiver" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          ::Process.run("git #{url}", shell: true)
                      # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag Process.run without a shell" do
        expect_no_issues medium, <<-'CRYSTAL'
          Process.run("git #{url}")
          CRYSTAL
      end

      it "does not flag shell: false" do
        expect_no_issues medium, <<-'CRYSTAL'
          Process.run("git #{url}", shell: false)
          CRYSTAL
      end

      it "does not flag a computed shell flag" do
        expect_no_issues medium, <<-'CRYSTAL'
          Process.run("git #{url}", shell: use_shell)
          CRYSTAL
      end

      it "does not flag an args array" do
        expect_no_issues medium, <<-CRYSTAL
          Process.run("git", ["clone", url])
          CRYSTAL
      end

      it "does not flag literal commands with a shell" do
        expect_no_issues medium, <<-CRYSTAL
          Process.run("git status", shell: true)
          CRYSTAL
      end
    end

    describe "sh -c" do
      it "flags the script after -c" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.run("sh", ["-c", "echo #{x}"])
                                 # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags bash" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.run("bash", ["-c", "echo #{x}"])
                                   # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags zsh" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.run("zsh", ["-c", "echo #{x}"])
                                  # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags /bin/sh" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.run("/bin/sh", ["-c", "echo #{x}"])
                                      # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags /bin/bash" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.run("/bin/bash", ["-c", "echo #{x}"])
                                        # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags args passed by name" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.run("sh", args: ["-c", "echo #{x}"])
                                       # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a tuple of args" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.run("sh", {"-c", "echo #{x}"})
                                 # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a concatenated script" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          Process.run("sh", ["-c", "echo " + x])
                                 # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag other flags" do
        expect_no_issues medium, <<-'CRYSTAL'
          Process.run("sh", ["-x", "echo #{x}"])
          CRYSTAL
      end

      it "does not flag other programs" do
        expect_no_issues medium, <<-'CRYSTAL'
          Process.run("git", ["-c", "echo #{x}"])
          CRYSTAL
      end

      it "does not flag interpolation before the flag" do
        expect_no_issues medium, <<-'CRYSTAL'
          Process.run("sh", ["#{x}", "-c", "echo"])
          CRYSTAL
      end

      it "does not flag literal scripts" do
        expect_no_issues medium, <<-CRYSTAL
          Process.run("sh", ["-c", "echo hi"])
          CRYSTAL
      end

      it "does not flag a missing script" do
        expect_no_issues medium, <<-CRYSTAL
          Process.run("sh", ["-c"])
          CRYSTAL
      end
    end

    describe "script options and call forms" do
      it "flags an option group that ends in c" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.run("bash", ["-lc", "echo #{x}"])
                                    # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags other shells from the default list" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.run("dash", ["-c", "echo #{x}"])
                                   # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags arguments listed one by one" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.capture("sh", "-c", "ls #{x}")
                                    # ^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a single array holding the whole command" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.run(["sh", "-c", "ls #{x}"])
                                 # ^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags Process.capture? and Process.capture_result" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          Process.capture?("sh", "-c", "ls #{x}")
                                     # ^^^^^^^^^ error: %{msg}
          Process.capture_result("sh", "-c", "ls #{y}")
                                           # ^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag an option group that does not end in c" do
        expect_no_issues medium, <<-'CRYSTAL'
          Process.run("bash", ["-cl", "echo #{x}"])
          CRYSTAL
      end

      it "does not flag a program that is not a shell" do
        expect_no_issues medium, <<-'CRYSTAL'
          Process.capture("git", "-c", "echo #{x}")
          CRYSTAL
      end

      it "does not flag arguments after the script" do
        expect_no_issues medium, <<-CRYSTAL
          Process.run("sh", ["-c", "echo $@", "--", x])
          CRYSTAL
      end

      it "does not flag a receiver that only ends in Process" do
        expect_no_issues medium, <<-'CRYSTAL'
          Other::Process.capture("sh", "-c", "ls #{x}")
          CRYSTAL
      end

      it "honours the Shells property" do
        expect_no_issues ShellCommandInterpolation.from_yaml("{MinConfidence: Medium, Shells: [dash]}"), <<-'CRYSTAL'
          Process.run("bash", ["-c", "echo #{x}"])
          CRYSTAL
        expect_issue ShellCommandInterpolation.from_yaml("{MinConfidence: Medium, Shells: [fizz]}"), <<-'CRYSTAL', msg: msg
          Process.run("fizz", ["-c", "echo #{x}"])
                                   # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "composition forms" do
      it "flags a command built with the format operator" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          system("ls %s" % dir)
               # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a command built with join on an array literal" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          system(["ls", dir].join(" "))
               # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a command extended with +=" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          cmd = "ls "
          cmd += dir
               # ^^^ error: %{msg}
          system(cmd)
          CRYSTAL
      end

      it "does not flag a command extended with a literal" do
        expect_no_issues medium, <<-CRYSTAL
          cmd = "ls "
          cmd += "-la"
          system(cmd)
          CRYSTAL
      end
    end

    describe "local variables" do
      it "flags a command held in a local variable" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          cmd = "git clone #{url}"
              # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          system(cmd)
          CRYSTAL
      end

      it "flags a concatenation held in a local variable" do
        expect_issue medium, <<-CRYSTAL, msg: msg
          cmd = "git clone " + url
              # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          system(cmd)
          CRYSTAL
      end

      it "flags a variable assigned in a block" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          items.each do |item|
            cmd = "rm #{item}"
                # ^^^^^^^^^^^^ error: %{msg}
            system(cmd)
          end
          CRYSTAL
      end

      it "reports a string used twice once" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          cmd = "git #{url}"
              # ^^^^^^^^^^^^ error: %{msg}
          system(cmd)
          system(cmd)
          CRYSTAL
      end

      it "does not flag a variable holding a literal" do
        expect_no_issues medium, <<-CRYSTAL
          cmd = "git status"
          system(cmd)
          CRYSTAL
      end

      it "does not flag an unknown variable" do
        expect_no_issues medium, <<-CRYSTAL
          system(cmd)
          CRYSTAL
      end

      it "does not flag a parameter" do
        expect_no_issues medium, <<-CRYSTAL
          def run(cmd)
            system(cmd)
          end
          CRYSTAL
      end

      it "does not see variables of other methods" do
        expect_no_issues medium, <<-'CRYSTAL'
          def one
            cmd = "git #{url}"
          end
          def two
            system(cmd)
          end
          CRYSTAL
      end
    end

    describe "constant values" do
      it "allows interpolating a local that holds a constant" do
        expect_no_issues medium, <<-'CRYSTAL'
          dir = "/tmp"
          system("ls #{dir}")
          CRYSTAL
      end

      it "allows interpolating a local that holds constant concatenation" do
        expect_no_issues medium, <<-'CRYSTAL'
          dir = "/" + "tmp"
          system("ls #{dir}")
          CRYSTAL
      end

      it "flags a local that holds request data with high confidence" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          dir = params["d"]
          system("ls #{dir}")
               # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a local with a constant and a non-constant assignment" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          dir = "/tmp"
          dir = other if flag
          system("ls #{dir}")
               # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "uses the frame of the assignment" do
        expect_no_issues medium, <<-'CRYSTAL'
          dir = "/tmp"
          items.each do
            cmd = "ls #{dir}"
            system(cmd)
          end
          CRYSTAL
      end
    end

    describe "safe pieces" do
      it "allows constants" do
        expect_no_issues medium, <<-'CRYSTAL'
          system("git clone #{URL}")
          CRYSTAL
      end

      it "allows numbers and symbols" do
        expect_no_issues medium, <<-'CRYSTAL'
          system("sleep #{5} #{:a}")
          CRYSTAL
      end

      it "allows numeric conversions" do
        expect_no_issues medium, <<-'CRYSTAL'
          system("sleep #{seconds.to_i}")
          CRYSTAL
      end

      it "allows a number read from JSON" do
        expect_no_issues medium, <<-'CRYSTAL'
          data = JSON.parse(params["data"])
          system("sleep #{data["seconds"].as_i}")
          CRYSTAL
      end

      it "allows sizes and digests" do
        expect_no_issues medium, <<-'CRYSTAL'
          system("head -c #{data.size} #{path.hexdigest}")
          CRYSTAL
      end

      it "allows Process.quote" do
        expect_no_issues medium, <<-'CRYSTAL'
          system("git clone #{Process.quote(url)}")
          CRYSTAL
      end

      it "allows Process.quote_posix" do
        expect_no_issues medium, <<-'CRYSTAL'
          system("a #{Process.quote_posix(a)}")
          CRYSTAL
      end

      it "does not accept Process.quote_windows" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          system("a #{Process.quote_windows(b)}")
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a global Process.quote" do
        expect_no_issues medium, <<-'CRYSTAL'
          system("git clone #{::Process.quote(url)}")
          CRYSTAL
      end

      it "allows quoted concatenation pieces" do
        expect_no_issues medium, <<-CRYSTAL
          system("git clone " + Process.quote(url))
          CRYSTAL
      end

      it "flags a call that is not neutral" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          system("git clone #{url.strip}")
               # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags when one piece of several is unsafe" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          system("git #{Process.quote(a)} #{b}")
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "confidence" do
      it "reports request data with high confidence" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          system("cd #{params["dir"]}")
               # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports request data held in a local variable with high confidence" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          dir = params["dir"]
          cmd = "cd #{dir}"
              # ^^^^^^^^^^^ error: %{msg}
          system(cmd)
          CRYSTAL
      end

      it "reports request data passed to a helper with high confidence" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          def run(command)
            system(command)
          end
          run("cd #{params["dir"]}")
            # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports a string read from JSON in the request with high confidence" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          data = JSON.parse(params["data"])
          system("cd #{data["dir"].as_s}")
               # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports request data mixed with other values with high confidence" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          system("cd #{ENV["HOME"]} #{params["dir"]} #{other}")
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports an element of request data with high confidence, but not its index" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          params["names"].split(",").each_with_index do |name, index|
            system("mkdir out-#{index}")
            system("convert #{name} out-#{index}.png")
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports request data put between quotes in a block with high confidence" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          names = params["names"].split(",")
          system("rm #{names.map { |name| "'#{name}'" }.join(" ")}")
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not report request data wrapped in Process.quote in a block by default" do
        expect_no_issues subject, <<-'CRYSTAL'
          names = params["names"].split(",")
          system("rm #{names.map { |name| Process.quote(name) }.join(" ")}")
          CRYSTAL
      end

      it "hides other values by default" do
        expect_no_issues subject, <<-'CRYSTAL'
          system("cd #{dir}")
          CRYSTAL
      end

      it "reports other values with medium confidence" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          system("cd #{dir}")
               # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports ENV mixed with other values with medium confidence" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          system("cd #{ENV["HOME"]} #{dir}")
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "hides ENV only commands with MinConfidence: Medium" do
        expect_no_issues medium, <<-'CRYSTAL'
          system("cd #{ENV["HOME"]}")
          CRYSTAL
      end

      it "hides ENV only commands by default" do
        expect_no_issues subject, <<-'CRYSTAL'
          system("cd #{ENV["HOME"]}")
          CRYSTAL
      end

      it "reports ENV[] with MinConfidence: Low" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          system("cd #{ENV["HOME"]}")
               # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports ENV[]? with MinConfidence: Low" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          system("cd #{ENV["HOME"]?}")
               # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports ENV.fetch with MinConfidence: Low" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          system("cd #{ENV.fetch("HOME", "/")}")
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not report request data wrapped in Process.quote" do
        expect_no_issues low, <<-'CRYSTAL'
          system("cd #{Process.quote(params["dir"])}")
          CRYSTAL
      end
    end

    describe "helper methods" do
      it "flags a call to a helper that runs a shell" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          def run(command)
            Process.run(command, shell: true)
          end
          run("git clone #{url}")
            # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a helper called inside another method" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          def run(command)
            system(command)
          end
          def clone(url)
            run("git clone #{url}")
              # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a helper that interpolates its parameter" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          def run(name)
            system("echo #{name}")
                 # ^^^^^^^^^^^^^^ error: %{msg}
          end
          run("a #{b}")
            # ^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a helper that uses a local variable" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          def run(name)
            line = "echo " + name
                 # ^^^^^^^^^^^^^^ error: %{msg}
            system(line)
          end
          run("a #{b}")
            # ^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a named argument of a helper" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          def run(dir, command)
            system(command)
          end
          run(dir: ".", command: "ls #{x}")
                               # ^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a helper with sh -c" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          def run(script)
            Process.run("sh", ["-c", script])
          end
          run("echo #{x}")
            # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a call on self" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          def run(command)
            system(command)
          end
          self.run("ls #{x}")
                 # ^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag literal arguments of helpers" do
        expect_no_issues medium, <<-CRYSTAL
          def run(command)
            system(command)
          end
          run("git status")
          CRYSTAL
      end

      it "does not flag arguments that do not reach the shell" do
        expect_no_issues medium, <<-'CRYSTAL'
          def run(command, label)
            system(command)
          end
          run("git status", "#{label}")
          CRYSTAL
      end

      it "does not flag helpers that quote the parameter" do
        expect_no_issues medium, <<-'CRYSTAL'
          def run(arg)
            system("echo #{Process.quote(arg)}")
          end
          run("a #{b}")
          CRYSTAL
      end

      it "does not flag helpers that run without a shell" do
        expect_no_issues medium, <<-'CRYSTAL'
          def run(command)
            Process.run(command)
          end
          run("git #{url}")
          CRYSTAL
      end

      it "does not follow a second hop" do
        expect_no_issues medium, <<-'CRYSTAL'
          def inner(command)
            system(command)
          end
          def outer(command)
            inner(command)
          end
          outer("git #{url}")
          CRYSTAL
      end

      it "does not flag calls with a receiver" do
        expect_no_issues medium, <<-'CRYSTAL'
          def run(command)
            system(command)
          end
          other.run("git #{url}")
          CRYSTAL
      end

      it "does not flag the helper's own plain parameter" do
        expect_no_issues medium, <<-CRYSTAL
          def run(command)
            system(command)
          end
          CRYSTAL
      end
    end

    describe "ExtraSinks" do
      it "flags configured sinks" do
        expect_issue extra, <<-'CRYSTAL', msg: msg
          Runner.exec("git #{url}")
                    # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags configured receiverless sinks" do
        expect_issue extra, <<-'CRYSTAL', msg: msg
          execute("git #{url}")
                # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags configured method name sinks" do
        expect_issue extra, <<-'CRYSTAL', msg: msg
          task.start("git #{url}")
                   # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not flag them by default" do
        expect_no_issues medium, <<-'CRYSTAL'
          Runner.exec("git #{url}")
          CRYSTAL
      end

      it "does not flag literals" do
        expect_no_issues extra, <<-CRYSTAL
          Runner.exec("git status")
          CRYSTAL
      end

      it "flags configured sinks through helpers" do
        expect_issue extra, <<-'CRYSTAL', msg: msg
          def go(command)
            Runner.exec(command)
          end
          go("git #{url}")
           # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "ExtraSanitizers" do
      it "allows configured sanitizers" do
        expect_no_issues sanitized, <<-'CRYSTAL'
          system("git #{Shell.escape(url)}")
          CRYSTAL
      end

      it "allows configured method name sanitizers" do
        expect_no_issues name_sanitized, <<-'CRYSTAL'
          system("git #{url.shell_escape}")
          CRYSTAL
      end

      it "allows a bare sanitizer name on a call with a receiver" do
        expect_no_issues bare_sanitized, <<-'CRYSTAL'
          system("git #{url.shell_escape}")
          CRYSTAL
      end

      it "flags values when the sanitizer is not configured" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          system("git #{Shell.escape(url)}")
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "honours sanitizers in helpers" do
        expect_no_issues sanitized, <<-'CRYSTAL'
          def run(arg)
            system("echo #{Shell.escape(arg)}")
          end
          run("a #{b}")
          CRYSTAL
      end
    end

    describe "excluded code" do
      it "skips spec files" do
        expect_no_issues medium, <<-'CRYSTAL', path: "src/thing_spec.cr"
          system("git #{url}")
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues medium, <<-'CRYSTAL'
          a = {{ system("git #{url}") }}
          macro run
            system("git #{url}")
          end
          {% if flag? %}
            system("git #{url}")
          {% end %}
          CRYSTAL
      end

      it "ignores commands without interpolation" do
        expect_no_issues medium, <<-CRYSTAL
          system("git status")
          `ls`
          Process.run("git", ["status"])
          CRYSTAL
      end

      it "inspects ordinary files" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          system("git #{url}")
               # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "request sources" do
      it "reports a routed parameter with high confidence" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          @[AC::Route::GET("/clone")]
          def clone(url : String)
            system("git clone #{url}")
                 # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not report a parameter of a def without a route annotation at high confidence" do
        expect_no_issues subject, <<-'CRYSTAL'
          def clone(url : String)
            system("git clone #{url}")
          end
          CRYSTAL
      end

      it "does not report a numeric routed parameter at high confidence" do
        expect_no_issues subject, <<-'CRYSTAL'
          @[AC::Route::GET("/clone")]
          def clone(id : Int32)
            system("git clone #{id}")
          end
          CRYSTAL
      end

      it "reports a value from ExtraSources with high confidence" do
        expect_issue sourced, <<-'CRYSTAL', msg: request_msg
          system("cd #{ctx.current_params["dir"]}")
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "reports a type and name from ExtraSources" do
        expect_issue sourced, <<-'CRYSTAL', msg: request_msg
          system("cd #{Input.value}")
               # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not treat the value as request data without ExtraSources" do
        expect_no_issues subject, <<-'CRYSTAL'
          system("cd #{current_params["dir"]}")
          CRYSTAL
      end
    end

    describe "request data under a parameters name" do
      it "reports the accessor of the framework without receiver" do
        expect_issue subject, <<-'CRYSTAL', msg: request_msg
          def run
            system("ls #{params["dir"]}")
                 # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not report an argument called params at the default level" do
        expect_no_issues subject, <<-'CRYSTAL'
          def run(params)
            system("ls #{params["dir"]}")
          end
          CRYSTAL
      end

      it "reports an argument called params one level lower" do
        expect_issue medium, <<-'CRYSTAL', msg: msg
          def run(params)
            system("ls #{params["dir"]}")
                 # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "a member of the parameters that the project declares as a number" do
      files = {"src/task.cr" => "class Settings\n  property weight : Int32\nend"}

      it "is reported, because the type of the parameters is not known" do
        expect_issue with_project(ShellCommandInterpolation.new, files), <<-'CRYSTAL', msg: request_msg
          system("send #{params.weight}")
               # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          system("send " + params.weight)
               # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end
  end
end
