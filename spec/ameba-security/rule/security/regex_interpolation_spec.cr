require "../../../spec_helper"

module Ameba::Rule::Security
  describe RegexInterpolation do
    msg = RegexInterpolation::MSG
    request_msg = RegexInterpolation::MSG_REQUEST
    subject = RegexInterpolation.new
    high = RegexInterpolation.from_yaml("MinConfidence: High")
    medium = RegexInterpolation.from_yaml("MinConfidence: Medium")
    low = RegexInterpolation.from_yaml("MinConfidence: Low")
    sourced = RegexInterpolation.from_yaml("{MinConfidence: Medium, ExtraSources: [current_params]}")

    describe "default confidence" do
      it "reports nothing for an unsafe value" do
        expect_no_issues subject, <<-'CRYSTAL'
          x = /^#{name}$/
          CRYSTAL
      end

      it "reports nothing for request data at high confidence" do
        expect_no_issues high, <<-CRYSTAL
          x = Regex.new(params["q"])
          CRYSTAL
      end
    end

    describe "regex literals" do
      it "flags an interpolated value at low confidence" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = /^#{name}$/
            # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "hides a low confidence flag from the medium level" do
        expect_no_issues medium, <<-'CRYSTAL'
          x = /^#{name}$/
          CRYSTAL
      end

      it "flags request data at medium confidence" do
        expect_issue medium, <<-'CRYSTAL', msg: request_msg
          x = /^#{params["name"]}$/
            # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a literal without interpolation" do
        expect_no_issues low, <<-CRYSTAL
          x = /^[a-z]+$/
          CRYSTAL
      end

      it "allows a constant piece" do
        expect_no_issues low, <<-'CRYSTAL'
          x = /^#{PATTERN}$/
          CRYSTAL
      end

      it "allows a number" do
        expect_no_issues low, <<-'CRYSTAL'
          x = /^#{42}$/
          CRYSTAL
      end

      it "allows a joined constant" do
        expect_no_issues low, <<-'CRYSTAL'
          x = /^(#{NAMES.join("|")})$/
          CRYSTAL
      end

      it "flags a joined value" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = /^(#{names.join("|")})$/
            # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows an integer conversion" do
        expect_no_issues low, <<-'CRYSTAL'
          x = /^#{value.to_i}$/
          CRYSTAL
      end

      it "allows an escaped piece" do
        expect_no_issues low, <<-'CRYSTAL'
          x = /^#{Regex.escape(name)}$/
          CRYSTAL
      end

      it "allows a union" do
        expect_no_issues low, <<-'CRYSTAL'
          x = /^#{Regex.union(names)}$/
          CRYSTAL
      end

      it "allows the source of another regex" do
        expect_no_issues low, <<-'CRYSTAL'
          x = /^#{other.source}$/
          CRYSTAL
      end

      it "follows a local variable that was escaped" do
        expect_no_issues low, <<-'CRYSTAL'
          safe = Regex.escape(name)
          x = /^#{safe}$/
          CRYSTAL
      end

      it "follows a local variable that holds an unsafe value" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          prefix = name
          x = /^#{prefix}$/
            # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "follows a local variable that holds request data" do
        expect_issue medium, <<-'CRYSTAL', msg: request_msg
          term = params["q"]
          x = /#{term}/
            # ^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a request piece through an extra source" do
        expect_issue sourced, <<-'CRYSTAL', msg: request_msg
          x = /#{current_params}/
            # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end

    describe "Regex.new" do
      it "flags a value at low confidence" do
        expect_issue low, <<-CRYSTAL, msg: msg
          x = Regex.new(pattern)
                      # ^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data at medium confidence" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          x = Regex.new(params["q"])
                      # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a concatenation with a value" do
        expect_issue low, <<-CRYSTAL, msg: msg
          x = Regex.new("^" + name)
                      # ^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags an interpolated string" do
        expect_issue low, <<-'CRYSTAL', msg: msg
          x = Regex.new("^#{name}$")
                      # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a regex built from a routed parameter" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          @[ARTA::Get("/search")]
          def search(q : String)
            Regex.new(q)
                    # ^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a value given as the source argument" do
        expect_issue low, <<-CRYSTAL, msg: msg
          x = Regex.new(source: pattern)
                              # ^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags request data given as the source argument" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          x = Regex.new(source: params["q"], options: Regex::Options::IGNORE_CASE)
                              # ^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "flags a value through an alias of the class" do
        expect_issue low, <<-CRYSTAL, msg: msg
          alias Pattern = Regex
          x = Pattern.new(pattern)
                        # ^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "says may for request data that went through a method the rule cannot see into" do
        expect_issue low, <<-CRYSTAL, msg: RegexInterpolation::MSG_MAY
          x = Regex.new(Cleaner.clean(params["q"]))
                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "does not call a lookup by a request key request data" do
        expect_issue low, <<-CRYSTAL, msg: msg
          x = Regex.new(PATTERNS[params["k"]])
                      # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows a literal string" do
        expect_no_issues low, <<-CRYSTAL
          x = Regex.new("^[a-z]+$")
          CRYSTAL
      end

      it "allows a constant" do
        expect_no_issues low, <<-CRYSTAL
          x = Regex.new(PATTERN)
          CRYSTAL
      end

      it "allows an escaped value" do
        expect_no_issues low, <<-CRYSTAL
          x = Regex.new(Regex.escape(name))
          CRYSTAL
      end

      it "allows an escaped request value" do
        expect_no_issues low, <<-CRYSTAL
          x = Regex.new("^" + Regex.escape(params["q"]))
          CRYSTAL
      end

      it "allows a union" do
        expect_no_issues low, <<-CRYSTAL
          x = Regex.new(Regex.union(names).source)
          CRYSTAL
      end

      it "ignores other classes" do
        expect_no_issues low, <<-CRYSTAL
          x = Matcher.new(pattern)
          y = Other::Regex.new(pattern)
          CRYSTAL
      end
    end

    describe "file filters" do
      it "skips spec files" do
        expect_no_issues low, <<-'CRYSTAL', path: "src/thing_spec.cr"
          x = /^#{name}$/
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues low, <<-'CRYSTAL'
          macro build
            {% x = /^#{name}$/ %}
          end
          CRYSTAL
      end
    end

    describe "request data under a parameters name" do
      it "reports the accessor of the framework without receiver" do
        expect_issue medium, <<-CRYSTAL, msg: request_msg
          def search
            Regex.new(params["q"])
                    # ^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "reports an argument called params one level lower" do
        expect_issue low, <<-CRYSTAL, msg: RegexInterpolation::MSG_MAY
          def search(params)
            Regex.new(params["q"])
                    # ^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end
    end

    describe "a member of the parameters that the project declares as a number" do
      files = {"src/task.cr" => "class Settings\n  property weight : Int32\nend"}

      it "is reported, because the type of the parameters is not known" do
        expect_issue with_project(RegexInterpolation.from_yaml("MinConfidence: Medium"), files), <<-'CRYSTAL', msg: request_msg
          x = /^weight-#{params.weight}$/
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end
  end
end
