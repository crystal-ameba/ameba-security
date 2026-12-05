require "../../../spec_helper"

module Ameba::Rule::Security
  describe HttpClientWithoutTimeouts do
    msg = HttpClientWithoutTimeouts::MSG
    subject = HttpClientWithoutTimeouts.new
    low = HttpClientWithoutTimeouts.from_yaml("MinConfidence: Low")

    it "reports nothing by default" do
      expect_no_issues subject, <<-CRYSTAL
        x = HTTP::Client.get(url)
        CRYSTAL
    end

    describe "class-level verbs" do
      {% for verb in %w[get post put patch delete head exec] %}
        it "flags HTTP::Client.{{ verb.id }}" do
          expect_issue low, <<-CRYSTAL, msg: msg
            x = HTTP::Client.{{ verb.id }}(url)
              # ^^^^^^^^^^^^^{{ "^".id * verb.size }}^^^^^ error: %{msg}
            CRYSTAL
        end
      {% end %}

      it "flags a call with a block" do
        expect_issue low, <<-CRYSTAL, msg: msg
          x = HTTP::Client.get(url) do |response|
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            response.body_io.gets_to_end
          end
          CRYSTAL
      end

      it "flags a global path" do
        expect_issue low, <<-CRYSTAL, msg: msg
          x = ::HTTP::Client.get(url)
            # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "ignores another receiver" do
        expect_no_issues low, <<-CRYSTAL
          x = Cache.get(url)
          CRYSTAL
      end
    end

    describe "HTTP::Client.new" do
      it "flags a client without timeouts" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def fetch(uri)
            client = HTTP::Client.new(uri)
                   # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            client.get("/")
          end
          CRYSTAL
      end

      it "allows a read timeout setter" do
        expect_no_issues low, <<-CRYSTAL
          def fetch(uri)
            client = HTTP::Client.new(uri)
            client.read_timeout = 30.seconds
            client.get("/")
          end
          CRYSTAL
      end

      {% for name in %w[connect_timeout write_timeout dns_timeout] %}
        it "allows a {{ name.id }} setter" do
          expect_no_issues low, <<-CRYSTAL
            def fetch(uri)
              client = HTTP::Client.new(uri)
              client.{{ name.id }} = 5.seconds
            end
            CRYSTAL
        end
      {% end %}

      it "allows a timeout set inside the block form" do
        expect_no_issues low, <<-CRYSTAL
          def fetch(uri)
            HTTP::Client.new(uri) do |client|
              client.connect_timeout = 5.seconds
              client.get("/")
            end
          end
          CRYSTAL
      end

      it "allows a timeout named argument" do
        expect_no_issues low, <<-CRYSTAL
          def fetch(uri)
            HTTP::Client.new(uri, read_timeout: 10.seconds)
          end
          CRYSTAL
      end

      it "allows a timeout named argument in another call of the method" do
        expect_no_issues low, <<-CRYSTAL
          def fetch(uri)
            options = build(connect_timeout: 3)
            HTTP::Client.new(uri)
          end
          CRYSTAL
      end

      it "flags a client when a timeout is set in another method" do
        expect_issue low, <<-CRYSTAL, msg: msg
          def build(uri)
            HTTP::Client.new(uri)
          # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end

          def tune(client)
            client.read_timeout = 5.seconds
          end
          CRYSTAL
      end
    end

    describe "file filters" do
      it "skips spec files" do
        expect_no_issues low, <<-CRYSTAL, path: "src/thing_spec.cr"
          x = HTTP::Client.get(url)
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues low, <<-CRYSTAL
          macro build
            {% x = HTTP::Client.get(url) %}
          end
          CRYSTAL
      end
    end
  end
end
