require "../../../spec_helper"

module Ameba::Rule::Security
  describe EcrUnescapedOutput do
    msg = EcrUnescapedOutput::MSG
    low_msg = EcrUnescapedOutput::MSG_LOW
    subject = EcrUnescapedOutput.new
    medium = EcrUnescapedOutput.from_yaml("MinConfidence: Medium")
    sourced = EcrUnescapedOutput.from_yaml("ExtraSources: [current_input]")
    low = EcrUnescapedOutput.from_yaml("MinConfidence: Low")
    escape_helpers = EcrUnescapedOutput.from_yaml("MinConfidence: Low\nEscapeHelpers: [clean]")
    safe_helpers = EcrUnescapedOutput.from_yaml("MinConfidence: Low\nSafeHelpers: [markup]")
    field_names = EcrUnescapedOutput.from_yaml("MinConfidence: Medium\nTextFieldNames: [nickname]")
    path = "views/page.html.ecr"

    describe "request data" do
      it "flags request data in text" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <p><%= env.params.query["q"] %></p>
               # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags request data assigned to a local" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <% term = params["q"] %>
          <p><%= term %></p>
               # ^^^^ error: %{msg}
          ECR
      end

      it "allows token names" do
        expect_no_issues low, <<-ECR, path: path
          <input name="csrf" value="<%= csrf_token %>">
          <meta content="<%= form.token(context) %>">
          ECR
      end

      it "allows an escaped value after a string transformation" do
        expect_no_issues low, <<-ECR, path: path
          <p><%= HTML.escape(item.title).strip.gsub("a", "b") %></p>
          ECR
      end

      it "flags a string transformation with a dynamic argument" do
        expect_issue low, <<-ECR, path: path, msg: low_msg
          <p><%= HTML.escape(item.title).sub("a", other) %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags request data held by a local named like a token" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <% token = params["token"] %>
          <input value="<%= token %>">
                          # ^^^^^ error: %{msg}
          ECR
      end

      it "allows request data wrapped in an escape helper" do
        expect_no_issues low, <<-ECR, path: path
          <p><%= HTML.escape(params["q"]) %></p>
          ECR
      end

      it "allows the raw query string and path" do
        expect_no_issues subject, <<-ECR, path: path
          <a href="/watch?<%= env.params.query %>">
          <p><%= request.path %></p>
          ECR
      end

      it "allows request data converted to a number" do
        expect_no_issues low, <<-ECR, path: path
          <p><%= params["page"].to_i %></p>
          ECR
      end
    end

    describe "contexts" do
      it "flags a stored text field in an attribute at high confidence" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <meta content="<%= channel.description %>">
                           # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags a value in a single quoted attribute" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <a title='<%= video.title %>'>
                      # ^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags a value after a closed attribute and a new one" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <a class="x" title="<%= item.name %>">
                                # ^^^^^^^^^ error: %{msg}
          ECR
      end

      it "reports another value in an attribute at medium confidence" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <a href="/x/<%= item.slug %>">
                        # ^^^^^^^^^ error: %{msg}
          ECR
      end

      it "hides another value in an attribute by default" do
        expect_no_issues subject, <<-ECR, path: path
          <a href="/x/<%= item.token %>">
          ECR
      end

      it "reports a stored text field in text at medium confidence" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <h1><%= user.name %></h1>
                # ^^^^^^^^^ error: %{msg}
          ECR
      end

      it "reports a stored text field read by key" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <h1><%= video["title"] %></h1>
                # ^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "reports an instance variable named like a text field" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <h1><%= @title %></h1>
                # ^^^^^^ error: %{msg}
          ECR
      end

      it "reports any other value in text at low confidence" do
        expect_issue low, <<-ECR, path: path, msg: low_msg
          <p><%= item.summary %></p>
               # ^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "hides any other value in text below low confidence" do
        expect_no_issues medium, <<-ECR, path: path
          <p><%= item.summary %></p>
          ECR
      end

      it "treats an output tag after a closed attribute as text" do
        expect_issue low, <<-ECR, path: path, msg: low_msg
          <a href="/x"><%= item.summary %></a>
                         # ^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags a value in a script block" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <script>var title = '<%= video.title %>';</script>
                                 # ^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags json in a script block" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <script>var data = <%= data.to_json %>;</script>
                               # ^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags a value in a script block with attributes" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <script type="text/javascript">var n = <%= count_text %>;</script>
                                                   # ^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "treats a value after the script block as text" do
        expect_issue low, <<-ECR, path: path, msg: low_msg
          <script>var a = 1;</script><p><%= note_text %></p>
                                          # ^^^^^^^^^ error: %{msg}
          ECR
      end

      it "allows json outside a script block" do
        expect_no_issues low, <<-ECR, path: path
          <div data-items='<%= items.to_json %>'></div>
          ECR
      end
    end

    describe "escaped and safe values" do
      it "allows the default escape helpers" do
        expect_no_issues low, <<-ECR, path: path
          <p><%= HTML.escape(user.name) %></p>
          <p><%= h(user.name) %></p>
          <p><%= x.h(user.name) %></p>
          <p><%= escape_html(user.name) %></p>
          <p><%= sanitize(user.bio) %></p>
          ECR
      end

      it "allows the default safe helpers" do
        expect_no_issues low, <<-ECR, path: path
          <%= render "header" %>
          <%= rendered %>
          <%= ecr "footer" %>
          <%= content_for "side" %>
          <%= yield_content "side" %>
          <%= embed "box" %>
          <%= partial "box" %>
          <%= translate("hello") %>
          <%= t("hello") %>
          ECR
      end

      it "allows path and url helpers" do
        expect_no_issues low, <<-ECR, path: path
          <a href="<%= users_path %>">
          <a href="<%= x.root_path %>">
          <a href="<%= base_url %>">
          ECR
      end

      it "allows literals constants and numbers" do
        expect_no_issues low, <<-ECR, path: path
          <p><%= "text" %> <%= 42 %> <%= LIMIT %> <%= items.size %> <%= item.id %> <%= item.user_id %> <%= index %></p>
          ECR
      end

      it "allows url encoders" do
        expect_no_issues low, <<-ECR, path: path
          <a href="/x/<%= URI.encode_path(name) %>">
          <a href="/x/<%= URI.encode_path_segment(name) %>">
          <a href="/x?q=<%= URI.encode_www_form(term) %>">
          <a href="/x?<%= HTTP::Params.encode({"q" => term}) %>">
          ECR
      end

      it "allows predicates and constant lookups" do
        expect_no_issues low, <<-ECR, path: path
          <p><%= item.visible? %> <%= Config.title %> <%= Routes.reverse("home") %></p>
          ECR
      end

      it "allows a conditional of safe values" do
        expect_no_issues low, <<-ECR, path: path
          <p class="<%= active ? "on" : "off" %>">
          ECR
      end

      it "allows a local assigned from an escape helper" do
        expect_no_issues low, <<-ECR, path: path
          <% title = HTML.escape(video.title) %>
          <title><%= title %></title>
          <h1 title="<%= title %>"><%= title.to_s %></h1>
          ECR
      end

      it "allows a local assigned from a safe helper" do
        expect_no_issues low, <<-ECR, path: path
          <% back = users_path %>
          <a href="<%= back %>">
          ECR
      end

      it "flags a local with one unescaped assignment" do
        expect_issue low, <<-ECR, path: path, msg: low_msg
          <% label = HTML.escape(a) %>
          <% label = other.summary %>
          <p><%= label %></p>
               # ^^^^^ error: %{msg}
          ECR
      end

      it "flags a local that is not assigned in the template" do
        expect_issue low, <<-ECR, path: path, msg: low_msg
          <p><%= label %></p>
               # ^^^^^ error: %{msg}
          ECR
      end

      it "reports an output tag inside a block" do
        expect_issue low, <<-ECR, path: path, msg: low_msg
          <% items.each do |item| %>
            <li><%= item.summary %></li>
                  # ^^^^^^^^^^^^ error: %{msg}
          <% end %>
          ECR
      end
    end

    describe "template kinds" do
      it "checks a plain ecr template that contains markup" do
        expect_issue low, <<-ECR, path: "views/page.ecr", msg: low_msg
          <p><%= item.summary %></p>
               # ^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "checks a html ecr template without markup text" do
        expect_issue low, <<-ECR, path: "views/part.html.ecr", msg: low_msg
          <%= item.summary %>
            # ^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "skips a plain ecr template without markup" do
        expect_no_issues low, <<-ECR, path: "views/part.ecr"
          name: <%= item.summary %>
          ECR
      end

      it "skips other double extensions" do
        %w[json xml yml cr txt js css md].each do |extension|
          expect_no_issues low, <<-ECR, path: "views/page.#{extension}.ecr"
            <p><%= item.summary %></p>
            ECR
        end
      end

      it "skips ruby and crystal files" do
        expect_no_issues low, <<-'CRYSTAL', path: "src/page.cr"
          x = "<p>#{item.summary}</p>"
          CRYSTAL
      end

      it "skips spec files" do
        expect_no_issues low, <<-ECR, path: "views/page_spec.cr"
          <p><%= item.summary %></p>
          ECR
      end
    end

    describe "fallback values" do
      it "allows a fallback with two safe sides" do
        expect_no_issues low, <<-ECR, path: path
          <p><%= HTML.escape(user.name) || "none" %></p>
          ECR
      end

      it "allows a fallback after a number conversion or a constant lookup" do
        expect_no_issues low, <<-ECR, path: path
          <p><%= params["page"].to_i? || 1 %></p>
          <p><%= Settings.get?("site") || "none" %></p>
          ECR
      end

      it "flags a fallback after a method that returns a value or nil" do
        expect_issue low, <<-ECR, path: path, msg: low_msg
          <p><%= details.first? || "none" %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "treats a fallback with a text field side as a text field" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <p><%= "none" || user.name %></p>
               # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end
    end

    describe "properties" do
      it "uses the configured escape helpers" do
        expect_no_issues escape_helpers, <<-ECR, path: path
          <p><%= clean(item.summary) %></p>
          ECR
        expect_issue escape_helpers, <<-ECR, path: path, msg: low_msg
          <p><%= HTML.escape(item.summary) %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "uses the configured safe helpers" do
        expect_no_issues safe_helpers, <<-ECR, path: path
          <p><%= markup(item) %></p>
          ECR
        expect_issue safe_helpers, <<-ECR, path: path, msg: low_msg
          <p><%= render("x") %></p>
               # ^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "uses the configured text field names" do
        expect_issue field_names, <<-ECR, path: path, msg: msg
          <p><%= user.nickname %></p>
               # ^^^^^^^^^^^^^ error: %{msg}
          ECR
        expect_no_issues field_names, <<-ECR, path: path
          <p><%= user.name %></p>
          ECR
      end
    end

    it "reports once per output tag" do
      expect_issue low, <<-ECR, path: path, msg: low_msg
        <p><%= a.summary %> <%= b.summary %></p>
             # ^^^^^^^^^ error: %{msg}
                              # ^^^^^^^^^ error: %{msg}
        ECR
    end

    describe "request sources" do
      it "flags a value from ExtraSources with high confidence" do
        expect_issue sourced, <<-ECR, path: path, msg: msg
          <p><%= ctx.current_input %></p>
               # ^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "does not report the value at high confidence without ExtraSources" do
        expect_no_issues subject, <<-ECR, path: path
          <p><%= ctx.current_input %></p>
          ECR
      end
    end
  end
end
