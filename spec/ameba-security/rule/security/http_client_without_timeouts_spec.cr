require "../../../spec_helper"

module Ameba::Rule::Security
  describe HttpClientWithoutTimeouts do
    msg = HttpClientWithoutTimeouts::MSG_ONE_SHOT
    both = "HTTP client has no connect timeout and no read timeout; set `connect_timeout` and `read_timeout`"
    high = HttpClientWithoutTimeouts.from_yaml("MinConfidence: High")
    low = HttpClientWithoutTimeouts.from_yaml("MinConfidence: Low")

    it "reports nothing at high confidence" do
      expect_no_issues high, <<-CRYSTAL
        x = HTTP::Client.get(url)
        CRYSTAL
    end

    describe "class-level verbs" do
      {% for verb in %w[get post put patch delete head options exec] %}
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
      it "flags a client without timeouts and names both" do
        expect_issue low, <<-CRYSTAL, msg: both
          def fetch(uri)
            client = HTTP::Client.new(uri)
                   # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            client.get("/")
          end
          CRYSTAL
      end

      it "flags a client that only has a read timeout and names the connect timeout" do
        expect_issue low, <<-CRYSTAL, msg: "HTTP client has no connect timeout; set `connect_timeout`"
          def fetch(uri)
            client = HTTP::Client.new(uri)
                   # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            client.read_timeout = 30.seconds
            client.get("/")
          end
          CRYSTAL
      end

      it "flags a client that only has a connect timeout and names the read timeout" do
        expect_issue low, <<-CRYSTAL, msg: "HTTP client has no read timeout; set `read_timeout`"
          def fetch(uri)
            client = HTTP::Client.new(uri)
                   # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            client.connect_timeout = 5.seconds
            client.get("/")
          end
          CRYSTAL
      end

      it "flags a client that only has write and dns timeouts" do
        expect_issue low, <<-CRYSTAL, msg: both
          def fetch(uri)
            client = HTTP::Client.new(uri)
                   # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            client.write_timeout = 5.seconds
            client.dns_timeout = 5.seconds
          end
          CRYSTAL
      end

      it "flags a client when the timeouts are set on another variable" do
        expect_issue low, <<-CRYSTAL, msg: both
          def fetch(uri, other)
            client = HTTP::Client.new(uri)
                   # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            other.connect_timeout = 5.seconds
            other.read_timeout = 30.seconds
          end
          CRYSTAL
      end

      it "flags a client that is not kept in a variable" do
        expect_issue low, <<-CRYSTAL, msg: both
          def fetch(uri)
            HTTP::Client.new(uri).get("/")
          # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags the timeout names as arguments, which the constructor does not take" do
        expect_issue low, <<-CRYSTAL, msg: both
          def fetch(uri)
            HTTP::Client.new(uri, read_timeout: 10.seconds)
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a client through an alias of the class" do
        expect_issue low, <<-CRYSTAL, msg: both
          alias Web = HTTP::Client
          client = Web.new(uri)
                 # ^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end

      it "allows both setters on the same variable" do
        expect_no_issues low, <<-CRYSTAL
          def fetch(uri)
            client = HTTP::Client.new(uri)
            client.connect_timeout = 5.seconds
            client.read_timeout = 30.seconds
            client.get("/")
          end
          CRYSTAL
      end

      it "allows both setters on an instance variable" do
        expect_no_issues low, <<-CRYSTAL
          def build(uri)
            @client = HTTP::Client.new(uri)
            @client.connect_timeout = 5
            @client.read_timeout = 30
          end
          CRYSTAL
      end

      it "allows both setters on a variable assigned from a conditional" do
        expect_no_issues low, <<-CRYSTAL
          def fetch(uri, secure)
            client = secure ? HTTP::Client.new(uri, tls: context) : HTTP::Client.new(uri)
            client.connect_timeout = 5.seconds
            client.read_timeout = 30.seconds
          end
          CRYSTAL
      end

      it "allows both setters inside a tap block" do
        expect_no_issues low, <<-CRYSTAL
          def build(uri)
            HTTP::Client.new(uri).tap do |client|
              client.connect_timeout = 5.seconds
              client.read_timeout = 30.seconds
            end
          end
          CRYSTAL
      end

      it "flags a tap block without setters" do
        expect_issue low, <<-CRYSTAL, msg: both
          def build(uri)
            HTTP::Client.new(uri).tap do |client|
          # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              client.compress = true
            end
          end
          CRYSTAL
      end

      it "allows both setters inside the block form" do
        expect_no_issues low, <<-CRYSTAL
          def fetch(uri)
            HTTP::Client.new(uri) do |client|
              client.connect_timeout = 5.seconds
              client.read_timeout = 30.seconds
              client.get("/")
            end
          end
          CRYSTAL
      end

      it "flags the block form without setters" do
        expect_issue low, <<-CRYSTAL, msg: both
          def fetch(uri)
            HTTP::Client.new(uri) do |client|
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              client.get("/")
            end
          end
          CRYSTAL
      end

      it "flags a client when the timeouts are set in another method" do
        expect_issue low, <<-CRYSTAL, msg: both
          def build(uri)
            HTTP::Client.new(uri)
          # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end

          def tune(client)
            client.connect_timeout = 5.seconds
            client.read_timeout = 5.seconds
          end
          CRYSTAL
      end

      it "ignores another class" do
        expect_no_issues low, <<-CRYSTAL
          client = Other::HTTP::Client.new(uri)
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
