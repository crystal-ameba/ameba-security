require "../../../spec_helper"

module Ameba::Rule::Security
  describe EcrUnescapedOutput do
    msg = EcrUnescapedOutput::MSG
    low_msg = EcrUnescapedOutput::MSG_LOW
    may_msg = EcrUnescapedOutput::MSG_MAY
    script_msg = EcrUnescapedOutput::MSG_SCRIPT
    subject = EcrUnescapedOutput.new
    medium = EcrUnescapedOutput.from_yaml("MinConfidence: Medium")
    sourced = EcrUnescapedOutput.from_yaml("ExtraSources: [current_input]")
    low = EcrUnescapedOutput.from_yaml("MinConfidence: Low")
    escape_helpers = EcrUnescapedOutput.from_yaml("MinConfidence: Low\nEscapeHelpers: [clean]")
    sanitizers = EcrUnescapedOutput.from_yaml("MinConfidence: Low\nSanitizers: [markup]")
    field_names = EcrUnescapedOutput.from_yaml("MinConfidence: Medium\nTextFieldNames: [nickname]")
    route_suffixes = EcrUnescapedOutput.from_yaml("MinConfidence: Low\nRouteHelperSuffixes: [_href]")
    safe_names = EcrUnescapedOutput.from_yaml("MinConfidence: Low\nSafeNames: [code]")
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

      it "reports the raw path and query one level below other request data" do
        expect_no_issues subject, <<-ECR, path: path
          <p><%= request.path %></p>
          ECR
        expect_issue medium, <<-ECR, path: path, msg: msg
          <a href="/items?<%= request.query %>">
                            # ^^^^^^^^^^^^^ error: %{msg}
          <p><%= env.request.path %></p>
               # ^^^^^^^^^^^^^^^^ error: %{msg}
          <p><%= request.uri.host %></p>
               # ^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "reports the request method one level below other request data" do
        expect_no_issues subject, <<-ECR, path: path
          <p><%= request.method %></p>
          ECR
        expect_issue medium, <<-ECR, path: path, msg: msg
          <p><%= request.method %></p>
               # ^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      [
        %(request.headers["Host"]), %(env.request.headers["user-agent"]?), %(request.headers.fetch("USER-AGENT")),
        %(request.headers.get("Host").first), %(request.headers.get?("User-Agent")),
        %(env.request.headers["Host"]? || "localhost:3000"), %("\#{request.headers["Host"]}\#{HTML.escape(params["q"])}"),
      ].each do |value|
        it "reports #{value} one level below other request data" do
          expect_no_issues subject, <<-ECR, path: path
            <p><%= #{value} %></p>
            ECR
          expect_issue medium, <<-ECR, path: path, msg: msg
            <p><%= #{value} %></p>
                 # #{"^" * value.size} error: %{msg}
            ECR
        end
      end

      it "reports a Host header held by a local one level below other request data" do
        expect_no_issues subject, <<-'ECR', path: path
          <% host = env.request.headers["Host"] %>
          <meta content="https://<%= host %>/x">
          <% url = "https://#{host}#{env.request.resource}" %>
          <a href="<%= url %>">
          ECR
        expect_issue medium, <<-'ECR', path: path, msg: msg
          <% host = env.request.headers["Host"] %>
          <meta content="https://<%= host %>/x">
                                   # ^^^^ error: %{msg}
          <% url = "https://#{host}#{env.request.resource}" %>
          <a href="<%= url %>">
                     # ^^^ error: %{msg}
          ECR
      end

      it "reports a User-Agent header that went through a method of the project two levels lower" do
        expect_no_issues medium, <<-ECR, path: path
          <p><%= shorten(request.headers["User-Agent"]) %></p>
          ECR
        expect_issue low, <<-ECR, path: path, msg: may_msg
          <p><%= shorten(request.headers["User-Agent"]) %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      [
        %(request.headers["Referer"]), %(request.headers["X-Forwarded-Host"]), %(request.headers["Accept-Language"]?),
        "request.headers[name]", "request.headers[HOST_HEADER]", "request.headers", %(request.cookies["host"].value),
        %(params.headers["Host"]), %(request.headers.fetch("User-Agent", "none")),
        %(request.headers.fetch("User-Agent", params["agent"])), %(request.headers.fetch("User-Agent", default: params["agent"])),
        %(request.headers.fetch("User-Agent") { params["agent"] }), %(request.headers.fetch("User-Agent", &fallback)),
        %(request.headers["User-Agent"]? || params["agent"]), "request.hostname", "request.host_with_port", "request.host",
      ].each do |value|
        it "flags #{value}" do
          expect_issue subject, <<-ECR, path: path, msg: msg
            <p><%= #{value} %></p>
                 # #{"^" * value.size} error: %{msg}
            ECR
        end
      end

      it "flags a Host header of a form part" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <% HTTP::FormData.parse(request) do |part| %>
          <p><%= part.headers["Host"] %></p>
               # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <% end %>
          ECR
      end

      it "flags a header of a request that a block receives, because it can be a stored one of somebody else" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <% requests.each do |request| %>
          <td><%= request.headers["User-Agent"] %></td>
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <td><%= request.not_nil!.headers["User-Agent"] %></td>
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <% current = request %>
          <td><%= current.headers["User-Agent"] %></td>
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <% headers = request.headers %>
          <td><%= headers["User-Agent"] %></td>
                # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <% end %>
          <% agents = requests.map { |request| request.headers["User-Agent"] }.join(", ") %>
          <p><%= agents %></p>
               # ^^^^^^ error: %{msg}
          ECR
      end

      it "flags a header name looked up in a local that can hold other request data" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <% source = params["raw"]? ? request.headers : params %>
          <p><%= source["host"] %></p>
               # ^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags other request data next to a Host or User-Agent header" do
        expect_issue subject, <<-'ECR', path: path, msg: msg
          <% url = "https://#{request.headers["Host"]}/items/#{params["slug"]}" %>
          <a href="<%= url %>">
                     # ^^^ error: %{msg}
          <% url = "https://#{request.headers["Host"]}#{request.path}?q=#{params["q"]}" %>
          <a href="<%= url %>">
                     # ^^^ error: %{msg}
          <p><%= "#{request.headers["User-Agent"]} #{normalize(params["q"])}" %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <script>var agent = "<%= "#{request.headers["User-Agent"]} #{HTML.escape(params["q"])}" %>";</script>
                                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags an extra source next to a Host header" do
        expect_issue sourced, <<-'ECR', path: path, msg: msg
          <p><%= "#{request.headers["Host"]} #{current_input}" %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "allows a whole parameter set of the context because it prints encoded" do
        expect_no_issues low, <<-ECR, path: path
          <a href="/items?<%= env.params.query %>">
          <a href='/items?<%= env.request.query_params %>'>
          <a href="/items?<%= env.request.form_params %>">
          <p><%= env.params.query.to_s %></p>
          <p><%= env.params.query.dup.not_nil! %></p>
          <p><%= env.request.query_params.clone.to_s %></p>
          ECR
      end

      it "allows a local that holds a copy of a parameter set" do
        expect_no_issues low, <<-ECR, path: path
          <% args = env.params.query.dup %>
          <% args.delete_all("page") %>
          <form action="/items?<%= args %>">
          ECR
      end

      it "flags the names and values of a copy of a parameter set" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <% args = env.params.query.dup %>
          <% args.each do |name, value| %>
            <input name="<%= name %>">
                           # ^^^^ error: %{msg}
            <input value="<%= value %>">
                            # ^^^^^ error: %{msg}
          <% end %>
          <a href="<%= args["next"] %>">
                     # ^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "allows a local when every assignment is a parameter set" do
        expect_no_issues low, <<-ECR, path: path
          <% if env.request.method == "POST" %>
            <% args = env.request.form_params %>
          <% else %>
            <% args = env.params.query %>
          <% end %>
          <% text = args.to_s %>
          <a href="/items?<%= text %>">
          ECR
      end

      it "flags a local with another assignment next to a parameter set" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <% args = env.params.query.to_s %>
          <% args = params["args"] if params["args"]? %>
          <a href="/items?<%= args %>">
                            # ^^^^ error: %{msg}
          <% text = env.params.query.to_s %>
          <% text += params["more"] %>
          <a href="/items?<%= text %>">
                            # ^^^^ error: %{msg}
          ECR
      end

      it "reports a parameter set in a script block" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <script>var query = "<%= env.params.query %>";</script>
                                 # ^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
        expect_issue subject, <<-ECR, path: path, msg: msg
          <% args = env.params.query.dup %>
          <script>var query = "<%= args %>";</script>
                                 # ^^^^ error: %{msg}
          ECR
      end

      [
        %(env.params.query["q"]), "env.params.query.to_h", "env.params.query.to_a", "env.params.query.inspect", "env.params.url",
        "env.params.json", "env.params.files", "URI.decode_www_form(env.params.query.to_s)",
      ].each do |value|
        it "flags #{value}, which prints raw text" do
          expect_issue subject, <<-ECR, path: path, msg: msg
            <a href="/items?<%= #{value} %>">
                              # #{"^" * value.size} error: %{msg}
            <% text = #{value} %>
            <a href="/items?<%= text %>">
                              # ^^^^ error: %{msg}
            ECR
        end
      end

      [
        "env.request.query", %(env.params.query.to_s.gsub("%3C", "<")), "env.params.query.to_json",
        "request.query_params", "request.form_params", "params.query", "search.params.query",
      ].each do |value|
        it "reports #{value} at medium confidence" do
          expect_no_issues subject, <<-ECR, path: path
            <a href="/items?<%= #{value} %>">
            ECR
          expect_issue medium, <<-ECR, path: path, msg: msg
            <a href="/items?<%= #{value} %>">
                              # #{"^" * value.size} error: %{msg}
            ECR
        end
      end

      it "reports a parameter object after the raw path one level lower" do
        expect_no_issues subject, <<-'ECR', path: path
          <a href="<%= "#{request.path}?#{request.query_params}" %>">next</a>
          ECR
        expect_issue medium, <<-'ECR', path: path, msg: msg
          <a href="<%= "#{request.path}?#{request.query_params}" %>">next</a>
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags a request parameter after the raw path" do
        expect_issue subject, <<-'ECR', path: path, msg: msg
          <a href="<%= "#{request.path}?q=#{params["q"]}" %>">
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <a href="<%= "#{request.path}#{request.query_params["q"]}" %>">
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <a href="<%= "#{request.path}?#{request.query_params}&x=#{params["x"]}" %>">
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <a href="<%= request.path + params["q"] %>">
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <% link = "#{request.path}?q=#{params["q"]}" %>
          <a href="<%= link %>">
                     # ^^^^ error: %{msg}
          <script>var link = "<%= "#{request.path}?q=#{HTML.escape(params["q"])}" %>";</script>
                                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      [
        %("\#{request.path}?\#{request.query}"), %("\#{request.headers["Host"]}\#{request.path}"),
        %("\#{request.path}?q=\#{HTML.escape(params["q"])}"),
      ].each do |value|
        it "reports #{value} one level lower" do
          expect_no_issues subject, <<-ECR, path: path
            <a href="<%= #{value} %>">
            ECR
          expect_issue medium, <<-ECR, path: path, msg: msg
            <a href="<%= #{value} %>">
                       # #{"^" * value.size} error: %{msg}
            ECR
        end
      end

      it "flags a parameter called query in a longer text" do
        expect_issue subject, <<-'ECR', path: path, msg: msg
          <p><%= "Results for #{params.query}" %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "does not lower the values of a parameter object" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <% request.query_params.each do |key, values| %>
            <td><%= key %></td>
                  # ^^^ error: %{msg}
          <% end %>
          ECR
      end

      it "does not lower a framework value that is named like a raw member" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <p><%= env.params.query["q"] %></p>
               # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags request data whatever its name" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <a href="<%= params["return_url"] %>">
                     # ^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <p><%= params["user_id"] %></p>
               # ^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "reports request data that went through a method of the project one level lower" do
        expect_no_issues subject, <<-ECR, path: path
          <p><%= normalize(params["q"]) %></p>
          ECR
        expect_issue medium, <<-ECR, path: path, msg: may_msg
          <p><%= normalize(params["q"]) %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "allows request data converted to a number" do
        expect_no_issues low, <<-ECR, path: path
          <p><%= params["page"].to_i %></p>
          ECR
      end
    end

    describe "contexts" do
      it "flags a stored text field in an attribute at medium confidence" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <meta content="<%= profile.description %>">
                           # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <meta content="<%= post.title %>">
                           # ^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "hides a stored text field by default" do
        expect_no_issues subject, <<-ECR, path: path
          <meta content="<%= post.title %>">
          <h1><%= post.title %></h1>
          <script>var title = '<%= photo.title %>';</script>
          ECR
      end

      it "flags a value in a single quoted attribute" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <a title='<%= photo.title %>'>
                      # ^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags a value after a closed attribute and a new one" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <a class="x" title="<%= item.name %>">
                                # ^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags a text field in a tag without quotes" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <option value=<%= user.name %>>
                          # ^^^^^^^^^ error: %{msg}
          <option <%= post.title %>>
                    # ^^^^^^^^^^ error: %{msg}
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

      it "flags a text field of an object in text at medium confidence" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <h1><%= post.title %></h1>
                # ^^^^^^^^^^ error: %{msg}
          <h1><%= user.name %></h1>
                # ^^^^^^^^^ error: %{msg}
          <p><%= @post.description %></p>
               # ^^^^^^^^^^^^^^^^^ error: %{msg}
          <p><%= current_user.bio %></p>
               # ^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags a text field of an object read by key" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <h1><%= photo["title"] %></h1>
                # ^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags a text field of an object after a string transformation" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <h1><%= post.title.to_s.strip %></h1>
                # ^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags a text field of a record that is looked up" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <h1><%= Post.find(id).title %></h1>
                # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "reports a local named like a text field at medium confidence" do
        expect_no_issues subject, <<-ECR, path: path
          <h1><%= title %></h1>
          <p><%= message.to_s %></p>
          ECR
        expect_issue medium, <<-ECR, path: path, msg: msg
          <h1><%= title %></h1>
                # ^^^^^ error: %{msg}
          ECR
      end

      it "reports an instance variable named like a text field at medium confidence" do
        expect_no_issues subject, <<-ECR, path: path
          <h1><%= @title %></h1>
          ECR
        expect_issue medium, <<-ECR, path: path, msg: msg
          <h1><%= @title %></h1>
                # ^^^^^^ error: %{msg}
          ECR
      end

      it "allows a text field called on a constant" do
        expect_no_issues low, <<-ECR, path: path
          <h1><%= Settings.name %></h1>
          ECR
      end

      it "reports a text field read through a constant at medium confidence" do
        expect_no_issues subject, <<-ECR, path: path
          <h1><%= Application.settings.title %></h1>
          ECR
        expect_issue medium, <<-ECR, path: path, msg: msg
          <h1><%= Application.settings.title %></h1>
                # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags request data named like a text field in text" do
        expect_issue subject, <<-ECR, path: path, msg: msg
          <h1><%= params["title"] %></h1>
                # ^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "reports any other value in text at low confidence" do
        expect_issue low, <<-ECR, path: path, msg: low_msg
          <p><%= item.summary %></p>
               # ^^^^^^^^^^^^ error: %{msg}
          <p><%= post.slug %></p>
               # ^^^^^^^^^ error: %{msg}
          ECR
      end

      it "allows an id of an object in text" do
        expect_no_issues low, <<-ECR, path: path
          <p><%= post.id %></p>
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
        expect_issue medium, <<-ECR, path: path, msg: msg
          <script>var title = '<%= photo.title %>';</script>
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

      it "gives json the level of the value it is called on" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <div data-items='<%= items.to_json %>'></div>
                             # ^^^^^^^^^^^^^ error: %{msg}
          ECR
        expect_issue subject, <<-ECR, path: path, msg: msg
          <div data-items='<%= params["q"].to_json %>'></div>
                             # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <p><%= params["q"].to_pretty_json %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "reports an escaped value in a script block one level lower" do
        expect_no_issues subject, <<-ECR, path: path
          <script>var title = '<%= HTML.escape(params["q"]) %>';</script>
          ECR
        expect_issue medium, <<-ECR, path: path, msg: script_msg
          <script>var q = '<%= HTML.escape(params["q"]) %>';</script>
                             # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
        expect_issue low, <<-ECR, path: path, msg: script_msg
          <script>var t = '<%= HTML.escape(photo.title) %>';</script>
                             # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "allows an escaped value outside a script block" do
        expect_no_issues low, <<-ECR, path: path
          <script>var a = 1;</script><p><%= HTML.escape(photo.title) %></p>
          ECR
      end

      it "allows a url encoded value in a script block" do
        expect_no_issues low, <<-ECR, path: path
          <script>var q = '<%= URI.encode_www_form(params["q"]) %>';</script>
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
          ECR
      end

      it "does not trust a helper name that is not an escape helper by default" do
        expect_issue low, <<-ECR, path: path, msg: low_msg
          <p><%= sanitize(user.bio) %></p>
               # ^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "allows the output of a Sanitize policy" do
        expect_no_issues low, <<-ECR, path: path
          <% policy = Sanitize::Policy::HTMLSanitizer.common %>
          <p><%= policy.process(user.bio) %></p>
          <p><%= Sanitize::Policy::HTMLSanitizer.common.process(params["q"]) %></p>
          ECR
      end

      it "does not count the output of a Sanitize policy inside a longer text as request data" do
        expect_no_issues medium, <<-'ECR', path: path
          <p><%= "<b>#{Sanitize::Policy::HTMLSanitizer.common.process(params["q"])}</b>" %></p>
          ECR
      end

      it "accepts a number read from JSON" do
        expect_no_issues low, <<-ECR, path: path
          <p><%= item["count"].as_i %></p>
          ECR
      end

      it "does not trust process on another object" do
        expect_issue low, <<-ECR, path: path, msg: low_msg
          <p><%= queue.process(user.bio) %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "allows the default sanitizers" do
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

      it "allows path and url helpers without a receiver" do
        expect_no_issues low, <<-ECR, path: path
          <a href="<%= users_path %>">
          <a href="<%= user_path(user) %>">
          <a href="<%= base_url %>">
          ECR
      end

      it "does not trust a path or url member of an object" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <img src="<%= user.avatar_url %>">
                      # ^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "does not trust a value that returns the stored value or nil" do
        expect_issue low, <<-ECR, path: path, msg: low_msg
          <p><%= notes["body"]? %></p>
               # ^^^^^^^^^^^^^^ error: %{msg}
          <p><%= entries.last? %></p>
               # ^^^^^^^^^^^^^ error: %{msg}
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
          <% title = HTML.escape(photo.title) %>
          <title><%= title %></title>
          <h1 title="<%= title %>"><%= title.to_s %></h1>
          ECR
      end

      it "allows a local assigned from a sanitizer" do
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

      it "accepts a template in another encoding" do
        expect_no_issues low, "<p>caf\xE9</p>", path: path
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
          <p><%= entries.first? || "none" %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <p><%= record.data["label"].as_s? || "none" %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "treats a fallback with a text field side as a text field" do
        expect_issue medium, <<-ECR, path: path, msg: msg
          <p><%= "none" || user.name %></p>
               # ^^^^^^^^^^^^^^^^^^^ error: %{msg}
          <p><%= user.name || user.login %></p>
               # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "keeps a fallback between locals named like text fields at medium confidence" do
        expect_no_issues subject, <<-ECR, path: path
          <p><%= title || name %></p>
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

      it "uses the configured sanitizers" do
        expect_no_issues sanitizers, <<-ECR, path: path
          <p><%= markup(item) %></p>
          ECR
        expect_issue sanitizers, <<-ECR, path: path, msg: low_msg
          <p><%= render("x") %></p>
               # ^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "uses the configured route helper suffixes" do
        expect_no_issues route_suffixes, <<-ECR, path: path
          <a href="<%= users_href %>">
          ECR
        expect_issue route_suffixes, <<-ECR, path: path, msg: msg
          <a href="<%= users_path %>">
                     # ^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "uses the configured safe names" do
        expect_no_issues safe_names, <<-ECR, path: path
          <p><%= item.code %></p>
          ECR
        expect_issue safe_names, <<-ECR, path: path, msg: low_msg
          <p><%= item.id %></p>
               # ^^^^^^^ error: %{msg}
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

    describe "a member of the parameters that the project declares as a number or a boolean" do
      pinned = "class Settings\n  property pinned : Bool\n  property page : Int32?\n  property started_at : Time\nend"
      reported = ->(template : String, files : Hash(String, String)) do
        source = Ameba::Source.new("<p>#{template}</p>", path)
        with_project(EcrUnescapedOutput.from_yaml("MinConfidence: Medium"), files).test(source)
        source.issues.map(&.message)
      end

      it "allows the value" do
        rule = with_project(EcrUnescapedOutput.from_yaml("MinConfidence: Low"), {"src/board.cr" => pinned})
        expect_no_issues rule, <<-ECR, path: path
          <table data-pinned="<%= params.pinned %>"><%= params.page %> <%= query_params.page %></table>
          <script>start(<%= env.params.pinned %>)</script>
          <p><%= params.pinned.to_s %> <%= params.page.not_nil!.abs %> <%= params.started_at.to_utc.to_rfc3339 %></p>
          ECR
      end

      it "flags a member of another object" do
        {
          "<%= Item.from_json(params[\"a\"]).page %>"                       => may_msg,
          "<%= JSON.parse(params[\"a\"]).page %>"                           => msg,
          "<%= StringScanner.new(params[\"a\"]).page %>"                    => msg,
          "<%= params[\"a\"].page %>"                                       => msg,
          "<%= params.item.page %>"                                         => msg,
          "<%= env.params.query.page %>"                                    => msg,
          "<%= params.as(Item).page %>"                                     => msg,
          "<% item = params %><%= item.page %>"                             => msg,
          "<% params = Item.new(env.request.body) %><%= params.page %>"     => may_msg,
          "<% params[\"a\"].each do |params| %><%= params.page %><% end %>" => msg,
        }.each do |template, message|
          reported.call(template, {"src/board.cr" => pinned}).should eq [message]
        end
      end

      it "flags a member of the parameters of an unknown object" do
        rule = with_project(EcrUnescapedOutput.from_yaml("MinConfidence: Low"), {"src/board.cr" => pinned})
        expect_issue rule, <<-ECR, path: path, msg: low_msg
          <p><%= item.params.page %></p>
               # ^^^^^^^^^^^^^^^^ error: %{msg}
          ECR
      end

      it "flags a value that more code has to be read for" do
        [
          "<%= params.page.first %>",
          "<%= params.page.as(String) %>",
          "<%= params.page.try(&.strip) %>",
          "<%= \"a\" + params.page %>",
          "<%= \"a \#{params.page}\" %>",
          "<%= params.page || 1 %>",
          "<% page = params.page %><%= page %>",
        ].each do |template|
          reported.call(template, {"src/board.cr" => pinned}).should eq [msg]
        end
      end

      it "flags a member that has another type somewhere in the project" do
        ["String", "String?", "Int32 | String", "Mode", "Attribute(Int32)", "Array(Int32)"].each do |type|
          reported.call("<%= params.page %>", {"src/board.cr" => "class Settings\n  property page : #{type}\nend"}).should eq [msg]
        end
        ["property page : String", "property page = 1", "get \"/boards/:page\" do\n  end"].each do |line|
          reported.call("<%= params.page %>", {"src/board.cr" => pinned, "src/form.cr" => "class Form\n  #{line}\nend"}).should eq [msg]
        end
      end

      it "flags another name, a call with an argument or a block, and a name of the standard library" do
        files = {"src/board.cr" => pinned.sub("page", "row")}
        ["params.page_url", "params[\"page\"]", "params.pinned(\"a\")", "params.pinned { \"a\" }", "params.row"].each do |value|
          reported.call("<%= #{value} %>", files).should eq [msg]
        end
      end

      it "flags a member that only a spec file or a dependency declares" do
        ["spec/board_spec.cr", "lib/board/src/board.cr"].each do |file|
          reported.call("<%= params.page %>", {file => pinned}).should eq [msg]
        end
      end
    end
  end
end
