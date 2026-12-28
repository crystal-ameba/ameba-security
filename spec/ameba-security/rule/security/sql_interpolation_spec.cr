require "../../../spec_helper"
require "file_utils"

private def with_tempdir(store_code : String, &)
  root = File.join(File.realpath(Dir.tempdir), "ameba-security-#{Random::Secure.hex(8)}")
  Dir.mkdir_p(File.join(root, "src/handlers"))
  File.write(File.join(root, "src/users.cr"), store_code)
  begin
    yield root
  ensure
    FileUtils.rm_rf(root)
  end
end

module Ameba::Rule::Security
  describe SqlInterpolation do
    piece_msg = SqlInterpolation::MSG_PIECE
    request_msg = SqlInterpolation::MSG_REQUEST
    request_may_msg = SqlInterpolation::MSG_REQUEST_MAY
    list_msg = SqlInterpolation::MSG_LIST
    list_may_msg = SqlInterpolation::MSG_LIST_MAY
    subject = without_files(SqlInterpolation.new)
    medium = without_files(SqlInterpolation.from_yaml("MinConfidence: Medium"))
    sourced = without_files(SqlInterpolation.from_yaml("ExtraSources: [current_input]"))
    sanitized = without_files(SqlInterpolation.from_yaml("ExtraSanitizers: [Shield.wrap]"))
    medium_rule = -> { without_files(SqlInterpolation.from_yaml("MinConfidence: Medium")) }
    low_rule = -> { without_files(SqlInterpolation.from_yaml("MinConfidence: Low")) }
    low = without_files(SqlInterpolation.from_yaml("MinConfidence: Low"))
    ignoring = without_files(SqlInterpolation.from_yaml("{IgnoredNames: [label], MinConfidence: Medium}"))

    describe "the format clause of an insert" do
      it "does not report the data after it" do
        expect_no_issues subject, <<-'CRYSTAL'
          db.exec("INSERT INTO events FORMAT JSONEachRow #{params["row"]}")
          db.exec("INSERT INTO events FORMAT ORC #{params["row"]}")
          CRYSTAL
      end

      it "does not report the data after it in any letter case" do
        expect_no_issues subject, <<-'CRYSTAL'
          db.exec("insert into events format jsoneachrow #{params["row"]}")
          db.exec("Insert Into events Format JSONEachRow #{params["row"]}")
          CRYSTAL
      end

      it "does not report any later piece" do
        expect_no_issues subject, <<-'CRYSTAL'
          db.exec("INSERT INTO events FORMAT JSONEachRow #{params["a"]}\n#{params["b"]}")
          CRYSTAL
      end

      it "does not report the data of a heredoc" do
        expect_no_issues subject, <<-'CRYSTAL'
          db.exec(<<-SQL)
            INSERT INTO events FORMAT JSONEachRow
            #{params["row"]}
          SQL
          CRYSTAL
      end

      it "does not report the data through a method of the project" do
        project = project_of({"src/store.cr" => "def store(row)\n  db.exec(\"INSERT INTO events FORMAT JSONEachRow \#{row}\")\nend"})
        rule = SqlInterpolation.new.tap(&.project = project)
        expect_no_issues rule, <<-CRYSTAL
          store(params["row"])
          CRYSTAL
      end

      it "still reports a piece in front of the clause" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.exec("INSERT INTO #{params["table"]} FORMAT JSONEachRow #{params["row"]}")
                               # ^^^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "still reports a value before a format that is not a clause" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.exec("insert into events (format) values (#{params["a"]}) returning id")
                                                       # ^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      %w[from as is in not like ilike between where and or on join left inner group order having limit union asc desc].each do |word|
        it "flags an insert with #{word} after a column called format" do
          source = Ameba::Source.new(%(db.exec("insert into archive (kind) select b.format #{word} \#{params["v"]}")), "src/sample.cr")
          subject.test(source)
          source.issues.map(&.message).should eq [request_msg]
        end
      end

      it "flags an insert with a column called format at the end of a line" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.exec("insert into archive (id)
            select id from books where format
            between 'a' and '#{params["last"]}'")
                             # ^^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "flags an insert in a heredoc that selects a column called format" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.exec(<<-SQL)
            insert into archive (title, format)
            select title, format
            from books where id = #{params["id"]}
                                  # ^^^^^^^^^^^^ error: %{request_msg}
          SQL
          CRYSTAL
      end

      it "does not change the word elsewhere" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.query("select format('%s', name) from users where id = #{params["id"]}")
                                                                    # ^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "does not change a statement that is not an insert" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.query("select * from users where format = 'x' and id = #{params["id"]}")
                                                                    # ^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end
    end

    describe "text that the parser splits" do
      it "reads words that an escape separates" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.exec("insert\ninto users (name) values (#{params["name"]})")
                                                     # ^^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "reads words that stand in neighbouring literals" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.exec("insert " \
                  "into users (name) values (#{params["name"]})")
                                             # ^^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "reads brackets inside a percent literal" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.query(%(where t.id in (#{params["ids"]})))
                                    # ^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "does not join words that an interpolation separates" do
        expect_no_issues subject, <<-'CRYSTAL'
          puts "insert #{params["coin"]} into the slot"
          CRYSTAL
      end

      it "flags a value next to a character that is written as bytes" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.query("select id from users where name = '\xE2\x82\xAC #{params["name"]}'")
                                                                    # ^^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end
    end

    describe "a list after in" do
      [
        %q(and id in (#{params["v"]})),
        %q(status in (#{params["v"]})),
        %q((data ->> 'id')::int in (#{params["v"]})),
        %q(payload ->> 'kind' in (#{params["v"]})),
        %q(#{joiner} author_id in (#{params["v"]})),
        %q(id #{negation}in (#{params["v"]})),
        %q( in (#{params["v"]})),
        %q(CREATE TABLE a PARTITION OF events FOR VALUES IN ('#{params["v"]}')),
        %q(id NOT IN (#{params["v"]})),
      ].each do |text|
        it "reports #{text}" do
          source = Ameba::Source.new(%(clause = "#{text}"), "src/sample.cr")
          subject.test(source)
          source.issues.map(&.message).should eq [request_msg]
        end
      end

      it "does not flag a word that only ends with in" do
        expect_no_issues low, <<-'CRYSTAL'
          message = "Please try the opt-in (#{params["status"]})"
          message = "No such built-in (#{params["name"]})"
          message = "Admin (#{params["name"]})"
          CRYSTAL
      end
    end

    describe "markup" do
      it "does not flag a page with form fields" do
        expect_no_issues low, <<-'CRYSTAL'
          page = <<-HTML
            <!doctype html>
            <select name="from">#{params["options"]}</select>
            HTML
          CRYSTAL
      end

      it "does not flag a script" do
        expect_no_issues low, <<-'CRYSTAL'
          script = "<SCRIPT>update(#{params["count"]}); set(1)</SCRIPT>"
          CRYSTAL
      end

      it "does not flag an XML document" do
        expect_no_issues low, <<-'CRYSTAL'
          query = "<?xml version='1.0'?><select>#{params["name"]}</select><from/>"
          CRYSTAL
      end

      it "does not flag a tag after an interpolation" do
        expect_no_issues low, <<-'CRYSTAL'
          page = "#{header}\n</div><select name=\"from\">#{params["options"]}</select>"
          CRYSTAL
      end

      it "does not flag text in a tag with attributes, without content or with an interpolated name" do
        expect_no_issues low, <<-'CRYSTAL'
          page = "<p class='seat'>Select a seat from #{params["row"]}</p>"
          page = "<br/>Select a seat from #{params["row"]}"
          page = "<h#{level}>Select a seat from #{params["row"]}</h#{level}>"
          page = "<seat-map>Select a seat from #{params["row"]}</seat-map>"
          page = "<x:seat>Select a seat from #{params["row"]}</x:seat>"
          CRYSTAL
      end

      it "flags SQL that stores markup" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.exec("insert into pages (html) values ('<p>#{params["body"]}</p>')")
                                                        # ^^^^^^^^^^^^^^ error: %{request_msg}
          db.exec("update t set body = '<b>#{params["body"]}</b>'")
                                           # ^^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "flags a comparison with an interpolated column" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          clause = "#{column} < 5 and id in (#{params["ids"]})"
                                             # ^^^^^^^^^^^^^ error: %{request_msg}
          clause = "#{column} <> '' and id in (#{params["ids"]})"
                                               # ^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "flags a comparison without blanks" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          clause = "#{column}<now() and id in (#{params["ids"]})"
                                               # ^^^^^^^^^^^^^ error: %{request_msg}
          clause = "#{column}<t.max and id in (#{params["ids"]})"
                                               # ^^^^^^^^^^^^^ error: %{request_msg}
          clause = "#{column}<? and id in (#{params["ids"]})"
                                           # ^^^^^^^^^^^^^ error: %{request_msg}
          clause = "#{column}<updated_at::date and id in (#{params["ids"]})"
                                                          # ^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end
    end

    describe "double splat arguments" do
      it "does not report a key of a double splat argument at high confidence" do
        expect_no_issues subject, <<-'CRYSTAL'
          def where(**params)
            params.each do |key, value|
              db.query("select id from users where #{key} = 1")
            end
          end
          CRYSTAL
      end

      it "does not report a value of a splat argument at high confidence" do
        expect_no_issues subject, <<-'CRYSTAL'
          def find(*params)
            db.query("select id from users where id = #{params.first}")
          end
          CRYSTAL
      end
    end

    describe "quoted pieces" do
      it "flags a value traced to request data" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.query("select id from users where name = '#{params["name"]}'")
                                                       # ^^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "flags a local that holds request data" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          name = params["name"]
          db.query("select id from users where name = '#{name}'")
                                                       # ^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "flags a string parameter" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def find(name : String)
            db.query("select id from users where name = '#{name}'")
                                                         # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags a nilable string parameter" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def find(name : String?)
            db.query("select id from users where name = '#{name}'")
                                                         # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags a string parameter in a heredoc" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def find(name : String)
            db.query(<<-SQL)
              select id from users
              where name = '#{name}'
                            # ^^^^ error: %{piece_msg}
            SQL
          end
          CRYSTAL
      end

      it "flags a pattern with wildcards" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def find(term : String)
            db.query("select id from users where name like '%#{term}%'")
                                                             # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags a quoted piece in a short fragment" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def find(name : String)
            clause = "where name = '#{name}'"
                                    # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags SQL words in any case" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def find(name : String)
            db.exec("DELETE FROM users WHERE name = '#{name}'")
                                                     # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags insert and update statements" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def add(name : String)
            db.exec("insert into users (name) values ('#{name}')")
                                                       # ^^^^ error: %{piece_msg}
            db.exec("update users set name = '#{name}'")
                                              # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags each quoted piece" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def find(a : String, b : String)
            db.query("select id from t where a = '#{a}' and b = '#{b}'")
                                                  # ^ error: %{piece_msg}
                                                                 # ^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "reports other values at medium confidence only" do
        expect_no_issues subject, <<-'CRYSTAL'
          db.query("select id from users where name = '#{@name}'")
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          db.query("select id from users where name = '#{@name}'")
                                                       # ^^^^^ error: %{piece_msg}
          CRYSTAL
      end

      it "reports untyped parameters at medium confidence only" do
        expect_no_issues subject, <<-'CRYSTAL'
          def find(name)
            db.query("select id from users where name = '#{name}'")
          end
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def find(name)
            db.query("select id from users where name = '#{name}'")
                                                         # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "reports block parameters at medium confidence only" do
        expect_no_issues subject, <<-'CRYSTAL'
          names.each { |n| db.query("select id from users where name = '#{n}'") }
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          names.each { |n| db.query("select id from users where name = '#{n}'") }
                                                                        # ^ error: %{piece_msg}
          CRYSTAL
      end

      it "does not flag a piece that is not between quotes" do
        expect_no_issues medium, <<-'CRYSTAL'
          def find(table : String)
            db.query("select id from #{table} where id = 1")
          end
          CRYSTAL
      end

      it "does not flag a piece with a quote on one side only" do
        expect_no_issues medium, <<-'CRYSTAL'
          def find(name : String)
            db.query("select id from users where name = '#{name} and a = 1")
          end
          CRYSTAL
      end

      it "does not flag strings that are not SQL" do
        expect_no_issues medium, <<-'CRYSTAL'
          def say(name : String)
            puts "Please select the name '#{name}' from the list"
            puts "He said '#{name}'"
          end
          CRYSTAL
      end

      it "flags a quoted piece after like in a short fragment" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def find(term : String)
            clause = "and name like '#{term}%'"
                                     # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "does not flag prose that mentions like or values" do
        expect_no_issues medium, <<-'CRYSTAL'
          raise "Use formats like '#{a}' or values (#{b})"
          CRYSTAL
      end

      it "flags a quoted piece in a show statement" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          db.query("SHOW DATABASES LIKE '#{name}'")
                                         # ^^^^ error: %{piece_msg}
          CRYSTAL
      end

      it "does not flag strings without interpolation" do
        expect_no_issues medium, <<-CRYSTAL
          db.query("select id from users where name = 'bob'")
          CRYSTAL
      end
    end

    describe "safe pieces" do
      it "allows constants and literals" do
        expect_no_issues medium, <<-'CRYSTAL'
          db.query("select id from users where kind = '#{KIND}' and a = '#{"x"}' and b = '#{User}'")
          CRYSTAL
      end

      it "allows a local that holds a constant" do
        expect_no_issues medium, <<-'CRYSTAL'
          kind = "admin"
          db.query("select id from users where kind = '#{kind}'")
          CRYSTAL
      end

      it "allows self" do
        expect_no_issues medium, <<-'CRYSTAL'
          db.query("select id from users where kind = '#{self}'")
          CRYSTAL
      end

      it "allows neutral values" do
        expect_no_issues medium, <<-'CRYSTAL'
          db.query("select id from users where a = '#{n.to_i}' and b = '#{list.size}' and c = '#{data.hexdigest}'")
          CRYSTAL
      end

      it "allows integer parameters" do
        expect_no_issues medium, <<-'CRYSTAL'
          def find(id : Int64, rate : Float64)
            db.query("select id from users where id = '#{id}' and rate = '#{rate}'")
          end
          CRYSTAL
      end

      it "allows scalar parameters" do
        expect_no_issues medium, <<-'CRYSTAL'
          def find(flag : Bool, uuid : UUID, at : Time)
            db.query("select id from users where a = '#{flag}' and b = '#{uuid}' and c = '#{at}'")
          end
          CRYSTAL
      end

      it "flags a parameter typed with a class at medium confidence" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def find(kind : Kind)
            db.query("select id from users where d = '#{kind}'")
                                                      # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags request data held in a parameter typed as the context" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          def find(context : HTTP::Server::Context)
            db.query("select id from users where d = '#{context.request.query_params["d"]}'")
                                                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{request_msg}
          end
          CRYSTAL
      end

      it "allows a value derived from a restricted parameter" do
        expect_no_issues medium, <<-'CRYSTAL'
          def find(at : Time)
            db.query("select id from users where d = '#{at.to_s("%F")}'")
          end
          CRYSTAL
      end

      it "flags a union with a string" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def find(name : String | Int32)
            db.query("select id from users where name = '#{name}'")
                                                         # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "allows values read from constants" do
        expect_no_issues medium, <<-'CRYSTAL'
          db.query("select id from t where a = '#{Kind::ADMIN.name}'")
          CRYSTAL
      end

      it "lowers a value with quotes replaced by hand by one step" do
        expect_no_issues medium, <<-'CRYSTAL'
          db.query("select id from t where a = '#{a.gsub("'", "''")}'")
          db.query("select id from t where a = '#{b.gsub('\'', "''")}'")
          db.query("select id from t where a = '#{c.gsub({'\'' => "\\'"})}'")
          CRYSTAL
        expect_issue low, <<-'CRYSTAL', piece_msg: piece_msg
          db.query("select id from t where a = '#{a.gsub("'", "''")}'")
                                                # ^^^^^^^^^^^^^^^^^ error: %{piece_msg}
          CRYSTAL
      end

      it "lowers request data with quotes replaced by hand to medium" do
        expect_no_issues subject, <<-'CRYSTAL'
          db.query("select id from t where a = '#{params["a"].gsub("'", "''")}'")
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', request_msg: request_msg
          db.query("select id from t where a = '#{params["a"].gsub("'", "''")}'")
                                                # ^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "flags values replaced for other characters" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          db.query("select id from t where a = '#{a.gsub("x", "y")}'")
                                                # ^^^^^^^^^^^^^^^^ error: %{piece_msg}
          CRYSTAL
      end

      it "does not let a name hide request data" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          table = params["table"]
          db.query("select id from t where a = '#{table}'")
                                                # ^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "allows ignored names" do
        expect_no_issues medium, <<-'CRYSTAL'
          db.query("select id from t where a = '#{table_name}' and b = '#{model.table_name}' and c = '#{columns}'")
          db.query("select id from t where a = '#{table}' and b = '#{column.name}'")
          ids = tables.join(",") { |t| "'#{t}'" }
          db.query("select id from t where name in (#{ids})")
          CRYSTAL
      end
    end

    describe "a check before the string" do
      levels = {"High" => subject, "Medium" => medium, "Low" => low}

      level_of = ->(code : String) do
        levels.each_key.find do |level|
          source = Ameba::Source.new(code, "src/sample.cr")
          levels[level].test(source)
          source.issues.present?
        end
      end

      [
        %q(return unless x.in?(ALLOWED)),
        %q(return unless x.in?("name", "age")),
        %q(return unless ALLOWED.includes?(x)),
        %q(x = "id" unless ALLOWED.includes?(x)),
        %q(return unless TABLE.has_key?(x)),
        %q(return unless x.matches?(/\A\w+\z/)),
        %q(return unless x =~ /\A\w+\z/),
        %q(return if x !~ /\A\w+\z/),
        %q(return unless x.match(/\A\w+\z/)),
        %q(return unless /\A\w+\z/.matches?(x)),
        %q(return unless /\A\w+\z/.match(x)),
        %q(return unless kind == "a" && x.in?(ALLOWED)),
        %q(return if !x.in?(ALLOWED)),
        %q(return unless !(x !~ /\A\w+\z/)),
        %q(known = x.in?(ALLOWED)),
      ].each do |check|
        it "lowers request data after `#{check}`" do
          level_of.call(%(x = params["x"]\n#{check}\ndb.query("select id from t order by \#{x}"))).should eq "Medium"
        end
      end

      [
        %q(return if x == ""),
        %q(return unless x == "asc"),
        %q(return if x != other),
        %q(return if x.empty?),
        %q(return if x.nil?),
        %q(return unless x.size < 10),
        %q(return unless x.starts_with?("a")),
        %q(return unless x.ends_with?("a")),
        %q(return unless x.includes?("@")),
        %q(return unless y.in?(ALLOWED)),
        %q(return unless ALLOWED.includes?(y)),
        %q(return if RESERVED.includes?(x)),
        %q(return CACHE[x] if CACHE.has_key?(x)),
        %q(return if x =~ /['";]/),
        %q(return unless x !~ /['";]/),
        %q(return unless !x.in?(RESERVED)),
        %q(log("known") if x.in?(ALLOWED)),
      ].each do |check|
        it "does not lower request data after `#{check}`" do
          level_of.call(%(x = params["x"]\n#{check}\ndb.query("select id from t order by \#{x}"))).should eq "High"
        end
      end

      [
        %q(return unless xs.all?(&.to_i?)),
        %q(return unless xs.all?(&.to_i64?)),
        %q(return if xs.any? { |x| x.to_s.to_i < 1 || x.to_s.to_i > 9 }),
        %q(return if xs.any? { |x| x.as_i < 1 }),
        %q(return if xs.any? { |x| !x.in?(ALLOWED) }),
        %q(return unless xs.all? { |x| ALLOWED.includes?(x.to_s) }),
        %q(return if xs.none? { |x| x =~ /\A\w+\z/ }),
      ].each do |check|
        it "lowers a list from the request after `#{check}`" do
          level_of.call(%(xs = params["xs"].split(",")\n#{check}\ndb.query("select id from t where id in (\#{xs.join(",")})"))).should eq "Medium"
        end
      end

      [
        %q(return if xs.any?),
        %q(return if xs.any?("a")),
        %q(return if xs.any?(&.empty?)),
        %q(return unless xs.all? { |x| x.includes?("@") }),
        %q(return unless xs.all? { |x| kind.in?(ALLOWED) }),
        %q(return unless xs.all?(&.to_i?(strict: false))),
        %q(return unless ys.all?(&.to_i?)),
        %q(return unless xs.all? { |x, _| ALLOWED.includes?(x) }),
      ].each do |check|
        it "does not lower a list from the request after `#{check}`" do
          level_of.call(%(xs = params["xs"].split(",")\n#{check}\ndb.query("select id from t where id in (\#{xs.join(",")})"))).should eq "High"
        end
      end

      it "lowers a list in the other branch of its check" do
        expect_issue medium, <<-'CRYSTAL', request_msg: request_msg
          post "/plans" do |env|
            stops = env.params.json["stops"].as(Array)
            if stops.any? { |stop| stop.to_s.to_i < 1 || stop.to_s.to_i > 126 }
              halt env, 400
            else
              db.exec("insert into plans (stops) values ('{#{stops.join(",")}}')")
                                                           # ^^^^^^^^^^^^^^^ error: %{request_msg}
            end
          end
          CRYSTAL
      end

      it "reads the check from a condition around the string" do
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]
          db.query("select id from t order by #{x}") if x.in?(ALLOWED)
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]
          db.query("select id from t order by #{x.in?(ALLOWED) ? x : "id"}")
          CRYSTAL
      end

      it "does not read the check from a condition that refuses known values" do
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          db.query("select id from t order by #{x}") unless x.in?(RESERVED)
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          db.query("select id from t order by #{x.in?(RESERVED) ? "id" : x}")
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          if x !~ /\A\w+\z/
            db.query("select id from t order by #{x}")
          end
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          unless x.in?(RESERVED)
            filter = "name = '#{x}'"
          end
          db.query("select id from t where #{filter}")
          CRYSTAL
      end

      it "reads the check from the value of a variable" do
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]
          order = ALLOWED.includes?(x) ? x : "id"
          db.query("select id from t order by #{order}")
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]
          x = ALLOWED.includes?(x) ? x : "id"
          db.query("select id from t order by #{x}")
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          x = ALLOWED.includes?(x) ? x : params["y"]
          db.query("select id from t order by #{x}")
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          order = params["x"]?.try { |x| ALLOWED.includes?(x) ? x : "id" }
          db.query("select id from t order by #{order}")
          CRYSTAL
      end

      it "lowers a longer expression over the checked value" do
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"].strip
          return unless x.in?(ALLOWED)
          x = x.upcase
          db.query("select id from t order by #{x.rstrip}")
          CRYSTAL
      end

      it "keeps the level of the part that has no check" do
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x, y = params["x"], params["y"]
          return unless x.in?(ALLOWED)
          db.query("select id from t where #{x + clean(y)}")
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x, y = clean(params["x"]), clean(params["y"])
          return unless x.in?(ALLOWED)
          db.query("select id from t where #{x + y}")
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "High"
          x, y = clean(params["x"]), params["y"]
          return unless x.in?(ALLOWED)
          db.query("select id from t where #{x + y}")
          CRYSTAL
      end

      it "lowers a value when its copy is checked" do
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]
          column = x
          return unless column.in?(ALLOWED)
          db.query("select id from t order by #{x}")
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]
          column = x
          return unless x.in?(ALLOWED)
          db.query("select id from t order by #{column}")
          CRYSTAL
      end

      it "does not lower a value when its copy holds another value at the check" do
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          column = x
          column = "name"
          return unless column.in?(ALLOWED)
          db.query("select id from t order by #{x}")
          CRYSTAL
      end

      it "does not lower a value that was read before its name got the checked one" do
        ["params[\"y\"]", "env.get(\"user\").as(String)"].each do |new_value|
          level_of.call(<<-CRYSTAL).should eq "High"
            x = params["x"]
            filter = "name = '\#{x}'"
            x = #{new_value}
            return unless x.in?(ALLOWED)
            db.query("select id from t where \#{filter}")
            CRYSTAL
          level_of.call(<<-CRYSTAL).should eq "High"
            x = params["x"]
            column = x
            x = #{new_value}
            return unless x.in?(ALLOWED)
            db.query("select id from t order by \#{column}")
            CRYSTAL
        end
      end

      it "lowers a value that is checked after it was read" do
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]
          filter = "name = '#{x}'"
          return unless x.in?(ALLOWED)
          db.query("select id from t where #{filter}")
          CRYSTAL
      end

      it "does not lower a value when only its name or its copy gets a default" do
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          filter = "name = '#{x}'"
          x = "id" unless x.in?(ALLOWED)
          db.query("select id from t where #{filter}")
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          column = x
          column = "id" unless column.in?(ALLOWED)
          db.query("select id from t order by #{x}")
          CRYSTAL
      end

      it "lowers a checked value that gets a default" do
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]? || "name"
          return unless x.in?(ALLOWED)
          x = ALLOWED.first if x.empty?
          db.query("select id from t order by #{x}")
          CRYSTAL
      end

      it "lowers request data that is checked without a variable" do
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          return unless ALLOWED.includes?(params["x"])
          db.query("select id from t order by #{params["x"]}")
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "High"
          return unless ALLOWED.includes?(params["x"])
          db.query("select id from t order by #{params["y"]}")
          CRYSTAL
      end

      it "asks for a check of each part that is request data" do
        level_of.call(<<-'CRYSTAL').should eq "High"
          x, y = params["x"], params["y"]
          return unless x.in?(ALLOWED)
          clause = "a = '#{x}' and b = '#{y}'"
          db.query("select id from t where #{clause}")
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x, y = params["x"], params["y"]
          return unless x.in?(ALLOWED) && y.matches?(/\A\w+\z/)
          clause = "a = '#{x}' and b = '#{y}' and c = #{escape_literal(params["z"])}"
          db.query("select id from t where #{clause}")
          CRYSTAL
      end

      it "does not lower the other pieces of the string" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          x = params["x"]
          return unless x.in?(ALLOWED)
          db.query("select id from t where a = '#{x}' and b = '#{params["y"]}'")
                                                               # ^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "does not lower request data that is checked after the string" do
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          db.query("select id from t order by #{x}")
          return unless x.in?(ALLOWED)
          CRYSTAL
      end

      it "does not lower a new value from the request" do
        ["x = params[\"y\"]", "x += params[\"y\"]", "x = \"\#{x} \#{params[\"y\"]}\""].each do |assignment|
          level_of.call(%(x = params["x"]\nreturn unless x.in?(ALLOWED)\n#{assignment}\ndb.query("select id from t order by \#{x}"))).should eq "High"
        end
      end

      it "does not count the old check for a new value that went through a project method" do
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]
          return unless x.in?(ALLOWED)
          x = clean(params["y"])
          db.query("select id from t order by #{x}")
          CRYSTAL
      end

      it "does not lower a new value that a block assigns" do
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          return unless x.in?(ALLOWED)
          parts.each { x = params["y"] }
          db.query("select id from t order by #{x}")
          CRYSTAL
      end

      it "does not read a check in a branch without the string" do
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          if sorted
            return unless x.in?(ALLOWED)
          else
            db.query("select id from t order by #{x}")
          end
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          case kind
          when "a" then return unless x.in?(ALLOWED)
          when "b" then db.query("select id from t order by #{x}")
          end
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "High"
          x = params["x"]
          case
          when sorted         then db.query("select id from t order by #{x}")
          when x.in?(ALLOWED) then db.query("select id from t")
          end
          CRYSTAL
      end

      it "reads the conditions before the branch with the string" do
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]
          case
          when !x.in?(ALLOWED) then halt env, 400
          when sorted          then db.query("select id from t order by #{x}")
          end
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]
          if !x.in?(ALLOWED)
            halt env, 400
          elsif sorted
            db.query("select id from t order by #{x}")
          end
          CRYSTAL
      end

      it "reads a check in a branch before the string" do
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]
          unless x.empty?
            return unless x.in?(ALLOWED)
          end
          db.query("select id from t order by #{x}")
          CRYSTAL
      end

      it "does not read a check in another handler or method" do
        level_of.call(<<-'CRYSTAL').should eq "High"
          DB.open(url) do |db|
            get "/names" do |env|
              x = env.params.query["x"]
              halt env, 400 unless x.in?(ALLOWED)
            end
            get "/ages" do |env|
              x = env.params.query["x"]
              db.query("select id from t order by #{x}")
            end
          end
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "High"
          def valid?
            ALLOWED.includes?(params["x"])
          end
          db.query("select id from t order by #{params["x"]}")
          CRYSTAL
      end

      it "reads a check around the block or in the proc that holds the string" do
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          def index(env)
            x = env.params.query["x"]
            return unless x.in?(ALLOWED)
            db.transaction { |tx| tx.query("select id from t order by #{x}") }
          end
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          x = params["x"]
          return unless x.in?(ALLOWED)
          db.transaction { |tx| tx.query("select id from t order by #{x}") }
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "Medium"
          get "/names", ->(env : HTTP::Server::Context) do
            x = env.params.query["x"]
            return unless x.in?(ALLOWED)
            db.query("select id from t order by #{x}")
          end
          CRYSTAL
      end

      it "does not take another variable with the same name for the checked one" do
        level_of.call(<<-'CRYSTAL').should eq "High"
          get "/names" do |env|
            id = env.params.query["id"]
            halt env, 400 unless id.matches?(/\A\d+\z/)
            names = env.params.query["names"].split(",").map { |id| id.strip }
            db.query("select id from t where name in (#{names.join(",")})")
          end
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "High"
          get "/names" do |env|
            id = env.params.query["id"]
            halt env, 400 unless id.matches?(/\A\d+\z/)
            env.params.query["ids"].split(",").each { |id| db.query("select id from t where id = #{id}") }
          end
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "High"
          get "/names" do |env|
            id = env.params.query["id"]
            names = env.params.query["names"].split(",").map { |id| id.strip }
            halt env, 400 unless id.matches?(/\A\d+\z/)
            db.query("select id from t where name in (#{names.join(",")})")
          end
          CRYSTAL
      end

      it "lowers a hand-quoted list" do
        list = "db.query(\"select id from t where id in (\#{xs.map { |x| \"'\#{x}'\" }.join(\",\")})\")"
        level_of.call("xs = params[\"xs\"].split(\",\")\n#{list}").should eq "High"
        level_of.call("xs = params[\"xs\"].split(\",\")\nreturn unless xs.all?(&.in?(ALLOWED))\n#{list}").should eq "Medium"
        level_of.call("xs = params[\"xs\"].split(\",\")\nreturn unless ys.all?(&.in?(ALLOWED))\n#{list}").should eq "High"
      end

      it "still reports a checked value that is lowered for other reasons" do
        level_of.call(<<-'CRYSTAL').should eq "Low"
          x = params["x"]
          return unless x.in?(ALLOWED)
          db.query("select id from t where a = '#{x.gsub("'", "''")}'")
          CRYSTAL
        level_of.call(<<-'CRYSTAL').should eq "Low"
          x = clean(params["x"])
          return unless x.in?(ALLOWED)
          db.query("select id from t where a = '#{x.gsub("'", "''")}'")
          CRYSTAL
      end
    end

    describe "IgnoredNames" do
      it "allows configured names" do
        expect_no_issues ignoring, <<-'CRYSTAL'
          db.query("select id from t where a = '#{label}'")
          CRYSTAL
      end

      it "flags default names that are no longer configured" do
        expect_issue ignoring, <<-'CRYSTAL', piece_msg: piece_msg
          db.query("select id from t where a = '#{table_name}'")
                                                # ^^^^^^^^^^ error: %{piece_msg}
          CRYSTAL
      end
    end

    describe "ExtraSanitizers" do
      it "allows the escape helpers of the database library" do
        expect_no_issues medium, <<-'CRYSTAL'
          db.query("select id from t where a = '#{Esc.escape_literal(a)}' and b = '#{escape_identifier(b)}'")
          db.query("select id from t where a = '#{PG::EscapeHelper.escape_literal(b)}'")
          CRYSTAL
      end

      it "does not accept names that no library defines" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          db.query("select id from t where a = '#{quote(a)}'")
                                                # ^^^^^^^^ error: %{piece_msg}
          CRYSTAL
      end

      it "allows configured sanitizers" do
        expect_no_issues sanitized, <<-'CRYSTAL'
          db.query("select id from t where a = '#{Shield.wrap(a)}'")
          CRYSTAL
      end

      it "flags values when the sanitizer is not configured" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          db.query("select id from t where a = '#{Shield.wrap(a)}'")
                                                # ^^^^^^^^^^^^^^ error: %{piece_msg}
          CRYSTAL
      end
    end

    describe "values without quotes" do
      it "flags request data in a comparison" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          db.query("select id from users where id = #{params["id"]}")
                                                    # ^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "flags request data in an order clause" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          sort = params["sort"]
          db.query("select id from users order by #{sort}")
                                                  # ^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "reports request data that went through a project method at medium confidence" do
        expect_no_issues subject, <<-'CRYSTAL'
          db.query("select id from users where id = #{clean(params["id"])}")
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', request_may_msg: request_may_msg
          db.query("select id from users where id = #{clean(params["id"])}")
                                                    # ^^^^^^^^^^^^^^^^^^^ error: %{request_may_msg}
          CRYSTAL
      end

      it "does not flag a number conversion" do
        expect_no_issues medium, <<-'CRYSTAL'
          db.query("select id from users where id = #{params["id"].to_i}")
          CRYSTAL
      end

      it "does not flag placeholders for a list from the request" do
        expect_no_issues medium, <<-'CRYSTAL'
          ids = params["ids"].split(",")
          db.query("select id from users where id in (#{ids.map { "?" }.join(", ")})", args: ids)
          db.query("select id from users where id in (#{ids.join(", ") { "?" }})", args: ids)
          db.query("select id from users where id in (#{ids.map_with_index { |_, i| "$#{i + 1}" }.join(", ")})", args: ids)
          CRYSTAL
      end

      it "does not flag a number conversion in a block" do
        expect_no_issues medium, <<-'CRYSTAL'
          ids = params["ids"].split(",").map(&.to_i64)
          limit = params["limit"]?.try(&.to_i) || 10
          db.query("select id from users where id in (#{ids.join(",")}) limit #{limit}")
          CRYSTAL
      end

      it "flags request data that a block returns" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          sort = params["sort"]?.try(&.downcase)
          order = %w[name age].map { |column| "#{column} #{sort}" }.join(", ")
          db.query("select id from users order by #{order}")
                                                  # ^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "flags request data that a block reads as a list" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          ids = params["ids"]?.try { |text| Array(String).from_json(text) } || [] of String
          db.query("select id from users where id in (#{ids.join(",")})")
                                                      # ^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "does not flag a column that a block selects by a request value" do
        expect_no_issues medium, <<-'CRYSTAL'
          sort = params["sort"]?.try { |name| COLUMNS.find { |column| column == name } } || "id"
          order = params["dir"]?.try { |value| DIRECTIONS.any? { |known| known == value } ? "desc" : "asc" }
          db.query("select id from users order by #{sort} #{order}")
          CRYSTAL
      end

      it "flags a request value that replaces a missing column" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          sort = params["sort"]?.try { |name| COLUMNS.find { |column| column == name } || name }
          db.query("select id from users order by #{sort}")
                                                  # ^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "does not flag a value of unknown origin without quotes" do
        expect_no_issues medium, <<-'CRYSTAL'
          def find(order : String)
            db.query("select id from users order by #{order}")
          end
          CRYSTAL
      end
    end

    describe "hand-quoted lists" do
      it "flags a list built with join and a block" do
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find(list : Array(String))
            ids = list.join(",") { |i| "'#{i}'" }
            db.query("select id from t where id in (#{ids})")
                                                    # ^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end

      it "flags a list reassigned from itself" do
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find(filters : Array(String))
            filters = filters.join(",") { |f| "'#{f}'" }
            db.query("select id from t where filter in (#{filters})")
                                                        # ^^^^^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end

      it "flags a list built inside the string" do
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find(list : Array(String))
            query = "select id from t where id in (#{list.join(",") { |i| "'#{i}'" }})"
                                                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end

      it "flags a list built with map and join" do
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find(list : Array(String))
            db.query("select id from t where id in (#{list.map { |i| "'#{i}'" }.join(",")})")
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end

      it "flags a mapped list held in a local" do
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find(list : Array(String))
            quoted = list.map { |i| "'#{i}'" }
            db.query("select id from t where id in (#{quoted.join(",")})")
                                                    # ^^^^^^^^^^^^^^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end

      it "flags a list in a lowercase fragment" do
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find(ids : Array(String))
            query = "select a"
            query += " and id in (#{ids.join(",") { |i| "'#{i}'" }})"
                                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end

      it "flags a list with wildcards around the elements" do
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find(list : Array(String))
            ids = list.join(",") { |i| "'%#{i}%'" }
            db.query("select id from t where id in (#{ids})")
                                                    # ^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end

      it "flags a list from request data" do
        expect_issue subject, <<-'CRYSTAL', list_msg: list_msg
          ids = params["ids"].split(",").join(",") { |i| "'#{i}'" }
          db.query("select id from t where id in (#{ids})")
                                                  # ^^^ error: %{list_msg}
          CRYSTAL
      end

      it "flags a list from a local assigned from a string collection parameter" do
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find(names : Array(String))
            picked = names.reject(&.empty?)
            ids = picked.join(",") { |i| "'#{i}'" }
            db.query("select id from t where id in (#{ids})")
                                                    # ^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end

      it "flags lists from other string collection parameters" do
        %w[Enumerable Indexable Set Iterator].each do |type|
          expect_issue medium, <<-CRYSTAL, list_may_msg: list_may_msg
            def find(list : #{type}(String))
              db.query("select id from t where id in (\#{list.join(",") { |i| "'\#{i}'" }})")
                                                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_may_msg}
            end
            CRYSTAL
        end
      end

      it "flags a list from a nilable string collection parameter" do
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find(list : Array(String)?)
            db.query("select id from t where id in (#{list.join(",") { |i| "'#{i}'" }})")
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_may_msg}
          end

          def other(list : Array(String) | Nil)
            db.query("select id from t where id in (#{list.join(",") { |i| "'#{i}'" }})")
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end

      it "flags a list from a splat of strings" do
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find(*names : String)
            db.query("select id from t where id in (#{names.join(",") { |i| "'#{i}'" }})")
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end

      it "reports a list from a local at medium confidence only" do
        expect_no_issues subject, <<-'CRYSTAL'
          ids = list.join(",") { |i| "'#{i}'" }
          db.query("select id from t where id in (#{ids})")
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          ids = list.join(",") { |i| "'#{i}'" }
          db.query("select id from t where id in (#{ids})")
                                                  # ^^^ error: %{list_may_msg}
          CRYSTAL
      end

      it "reports a list from an instance variable at medium confidence only" do
        expect_no_issues subject, <<-'CRYSTAL'
          def find
            db.query("select id from t where id in (#{@ids.join(",") { |i| "'#{i}'" }})")
          end
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find
            db.query("select id from t where id in (#{@ids.join(",") { |i| "'#{i}'" }})")
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end

      it "reports a list from an untyped or differently typed parameter at medium confidence only" do
        expect_no_issues subject, <<-'CRYSTAL'
          def find(list)
            db.query("select id from t where id in (#{list.join(",") { |i| "'#{i}'" }})")
          end
          def other(list : Array(Int32))
            db.query("select id from t where id in (#{list.join(",") { |i| "'#{i}'" }})")
          end
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find(list : Array(Int32))
            db.query("select id from t where id in (#{list.join(",") { |i| "'#{i}'" }})")
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end

      it "reports a list from a call result at medium confidence only" do
        expect_no_issues subject, <<-'CRYSTAL'
          db.query("select id from t where id in (#{load_ids.join(",") { |i| "'#{i}'" }})")
          CRYSTAL
      end

      it "reports an unused list at medium confidence only" do
        expect_no_issues subject, <<-'CRYSTAL'
          def quoted(list)
            list.join(",") { |i| "'#{i}'" }
          end
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', list_msg: list_msg
          def quoted(list)
            list.join(",") { |i| "'#{i}'" }
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_msg}
          end
          CRYSTAL
      end

      it "does not flag a list in a string that is not SQL" do
        expect_no_issues medium, <<-'CRYSTAL'
          puts "Items: #{list.join(",") { |i| "'#{i}'" }}"
          names = list.map { |i| "'#{i}'" }.join(",")
          puts "Names: #{names}"
          CRYSTAL
      end

      it "reports a used list once" do
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          ids = list.join(",") { |i| "'#{i}'" }
          db.query("select id from t where id in (#{ids})")
                                                  # ^^^ error: %{list_may_msg}
          CRYSTAL
      end

      it "allows lists of constant elements" do
        expect_no_issues medium, <<-'CRYSTAL'
          ids = list.join(",") { |i| "'#{KIND}'" }
          db.query("select id from t where id in (#{ids})")
          CRYSTAL
      end

      it "allows lists that come from constants" do
        expect_no_issues medium, <<-'CRYSTAL'
          ids = KINDS.keys.map { |i| "'#{i}'" }.join(",")
          other = Kind::ALL.join(",") { |i| "'#{i.token}'" }
          db.query("select id from t where id in (#{ids}) or x in (#{other})")
          CRYSTAL
      end

      it "allows lists of numbers" do
        expect_no_issues medium, <<-'CRYSTAL'
          ids = list.join(",") { |i| "'#{i.to_i}'" }
          db.query("select id from t where id in (#{ids})")
          CRYSTAL
      end

      it "allows lists of escaped elements" do
        expect_no_issues medium, <<-'CRYSTAL'
          ids = list.join(",") { |i| "'#{escape_literal(i)}'" }
          db.query("select id from t where id in (#{ids})")
          CRYSTAL
      end

      it "allows joins without quoting" do
        expect_no_issues medium, <<-'CRYSTAL'
          ids = list.join(",") { |i| i.to_s }
          marks = list.map { |i| "$#{i}" }.join(",")
          db.query("select id from t where id in (#{ids}) or x in (#{marks})")
          CRYSTAL
      end

      it "allows joins of placeholders" do
        expect_no_issues medium, <<-'CRYSTAL'
          marks = list.join(",") { "?" }
          db.query("select id from t where id in (#{marks})", args: list)
          CRYSTAL
      end
    end

    describe "excluded code" do
      it "skips spec files" do
        expect_no_issues medium, <<-'CRYSTAL', path: "src/thing_spec.cr"
          db.query("select id from users where name = '#{name}'")
          CRYSTAL
      end

      %w[db/migrate/001_create.cr migrations/001_create.cr src/db/migrations/001_create.cr].each do |path|
        it "skips the migration file #{path}" do
          expect_no_issues medium, <<-'CRYSTAL', path: path
            db.query("select id from users where name = '#{name}'")
            CRYSTAL
        end
      end

      it "inspects a query file next to migrations" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg, path: "src/db/queries.cr"
          db.query("select id from users where name = '#{name}'")
                                                       # ^^^^ error: %{piece_msg}
          CRYSTAL
      end

      it "skips macro code" do
        expect_no_issues medium, <<-'CRYSTAL'
          a = {{ "select id from users where name = '#{name}'" }}
          macro run
            db.query("select id from users where name = '#{name}'")
          end
          {% if flag? %}
            db.query("select id from users where name = '#{name}'")
          {% end %}
          CRYSTAL
      end

      it "inspects ordinary files" do
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          db.query("select id from users where name = '#{name}'")
                                                       # ^^^^ error: %{piece_msg}
          CRYSTAL
      end
    end

    describe "request sources" do
      it "flags a value from ExtraSources" do
        expect_issue sourced, <<-'CRYSTAL', request_msg: request_msg
          db.query("select id from users where name = '#{ctx.current_input}'")
                                                       # ^^^^^^^^^^^^^^^^^ error: %{request_msg}
          CRYSTAL
      end

      it "flags a value that a call from ExtraSources hands to its block" do
        rule = without_files(SqlInterpolation.from_yaml("ExtraSources: [Uploads.map]"))
        expect_issue rule, <<-'CRYSTAL', request_msg: request_msg
          Uploads.map(env) { |row| db.query("select id from users where name = #{row}") }
                                                                               # ^^^ error: %{request_msg}
          CRYSTAL
      end

      it "does not report the value at high confidence without ExtraSources" do
        expect_no_issues subject, <<-'CRYSTAL'
          db.query("select id from users where name = '#{ctx.current_input}'")
          CRYSTAL
      end
    end

    describe "request data under a parameters name" do
      it "reports the accessor of the framework without receiver" do
        expect_issue subject, <<-'CRYSTAL', request_msg: request_msg
          def find
            db.query("select id from items where name = '#{params["name"]}'")
                                                         # ^^^^^^^^^^^^^^ error: %{request_msg}
          end
          CRYSTAL
      end

      it "does not report an argument called params at the default level" do
        expect_no_issues subject, <<-'CRYSTAL'
          def find(params)
            db.query("select id from items where name = '#{params["name"]}'")
          end
          CRYSTAL
      end

      it "reports an argument called params one level lower" do
        expect_issue medium, <<-'CRYSTAL', request_msg: request_may_msg
          def find(params)
            db.query("select id from items where name = '#{params["name"]}'")
                                                         # ^^^^^^^^^^^^^^ error: %{request_msg}
          end
          CRYSTAL
      end
    end

    describe "request data passed to a project method" do
      call_msg = SqlInterpolation::MSG_CALL
      call_may_msg = SqlInterpolation::MSG_CALL_MAY
      users = "module Users\n  def self.find_by_name(name : String)\n    x = 1\n    DB.query(\"select * from users where name = '\#{name}'\")\n  end\nend"
      through = "(through `find_by_name`, src/users.cr:4)"

      reported = ->(rule : SqlInterpolation, code : String, files : Hash(String, String)) do
        source = Ameba::Source.new(code, "src/handlers/users.cr")
        with_project(rule, files).test(source)
        source.issues.map { |issue| {issue.message, issue.location.try(&.line_number)} }
      end

      it "reports the call that passes request data, at high confidence" do
        reported.call(SqlInterpolation.new, "Users.find_by_name(params[\"name\"])", {"src/users.cr" => users}).should eq [
          {"Request data is passed to a method that builds it into SQL by text #{through}; bind it as a query parameter", 1},
        ]
        call_msg.should eq "Request data is passed to a method that builds it into SQL by text %s; bind it as a query parameter"
      end

      it "reports request data that went through another call at medium confidence" do
        code = "Users.find_by_name(clean(params[\"name\"]))"
        reported.call(SqlInterpolation.new, code, {"src/users.cr" => users}).should be_empty
        reported.call(medium_rule.call, code, {"src/users.cr" => users}).should eq [
          {"Request data may be passed to a method that builds it into SQL by text #{through}; bind it as a query parameter", 1},
        ]
        call_may_msg.should contain "may be passed"
      end

      it "reports request data that is checked before the call at medium confidence" do
        checked = "name = params[\"name\"]\nreturn unless name.in?(NAMES)\nUsers.find_by_name(name)"
        reported.call(SqlInterpolation.new, checked, {"src/users.cr" => users}).should be_empty
        reported.call(medium_rule.call, checked, {"src/users.cr" => users}).map(&.[1]).should eq [3]
        unchecked = "name = params[\"name\"]\nreturn unless other.in?(NAMES)\nUsers.find_by_name(name)"
        reported.call(SqlInterpolation.new, unchecked, {"src/users.cr" => users}).map(&.[1]).should eq [3]
      end

      it "reports a value that was handed to the call in a local" do
        code = "name = params[\"name\"]\nUsers.find_by_name(name)"
        reported.call(SqlInterpolation.new, code, {"src/users.cr" => users}).map(&.[1]).should eq [2]
      end

      it "reports a piece that is not quoted" do
        files = {"src/users.cr" => "module Users\n  def self.drop(id)\n    DB.exec(\"delete from users where id = \#{id}\")\n  end\nend"}
        reported.call(SqlInterpolation.new, "Users.drop(params[\"id\"])", files).size.should eq 1
      end

      it "reports a quoted list" do
        files = {"src/users.cr" => "module Users\n  def self.find_all(ids : Array(String))\n    DB.query(\"select * from users where id in (\#{ids.map { |i| \"'\#{i}'\" }.join(\",\")})\")\n  end\nend"}
        reported.call(SqlInterpolation.new, "Users.find_all(params[\"ids\"].split(\",\"))", files).size.should eq 1
      end

      it "reports a method with text that is not valid UTF-8" do
        files = {"src/users.cr" => "module Users\n  def self.find_by_name(name)\n    DB.query(\"select * from users where name = '\\x89\#{name}'\")\n  end\nend"}
        reported.call(SqlInterpolation.new, "Users.find_by_name(params[\"name\"])", files).size.should eq 1
      end

      it "reports request data next to a long file that repeats a SQL word" do
        code = "DB.query(\"select * from users where name = '\#{params[\"name\"]}'\")"
        long_file = ->(line : String) { {"src/page.cr" => "def page(name)\n  \"#{line * 5_000}\#{name}\"\nend"} }
        reported.call(SqlInterpolation.new, code, long_file.call("show item\n")).size.should eq 1
        reported.call(SqlInterpolation.new, code, long_file.call("select item\n")).size.should eq 1
      end

      it "reports one entry for each argument" do
        files = {"src/users.cr" => "module Users\n  def self.find_by(a, b)\n    DB.query(\"select * from users where a = '\#{a}' and b = '\#{b}'\")\n  end\nend"}
        reported.call(SqlInterpolation.new, "Users.find_by(params[\"a\"], params[\"b\"])", files).size.should eq 2
        reported.call(SqlInterpolation.new, "Users.find_by(params[\"a\"], 1)", files).size.should eq 1
      end

      it "matches a top-level method of another file (case 1)" do
        files = {"src/helpers.cr" => "def find_user(name)\n  DB.query(\"select * from users where name = '\#{name}'\")\nend"}
        reported.call(SqlInterpolation.new, "find_user(params[\"name\"])", files).size.should eq 1
        reported.call(SqlInterpolation.new, "find_user(\"bob\")", files).should be_empty
      end

      it "matches a class method by the name of its type (case 2)" do
        reported.call(SqlInterpolation.new, "Users.find_by_name(params[\"name\"])", {"src/users.cr" => users}).size.should eq 1
        reported.call(SqlInterpolation.new, "Accounts.find_by_name(params[\"name\"])", {"src/users.cr" => users}).should be_empty
      end

      it "matches the only method with a name on another receiver (case 3)" do
        files = {"src/repo.cr" => "class Repo\n  def drop_row(name)\n    DB.exec(\"delete from rows where name = '\#{name}'\")\n  end\nend"}
        reported.call(SqlInterpolation.new, "repo.drop_row(params[\"name\"])", files).size.should eq 1
        reported.call(SqlInterpolation.new, "repo.drop_row(params[\"name\"])", files.merge({"src/other.cr" => "def drop_row(x)\nend"})).should be_empty
      end

      it "follows two methods" do
        files = {
          "src/handlers.cr" => "def lookup(name)\n  Users.find_by_name(name)\nend",
          "src/users.cr"    => users,
        }
        result = reported.call(SqlInterpolation.new, "lookup(params[\"name\"])", files)
        result.size.should eq 1
        result.first[0].should contain "(through `lookup`, src/users.cr:4)"
      end

      it "does not follow a fourth method" do
        files = {
          "src/a.cr"     => "def first(x)\n  second(x)\nend",
          "src/b.cr"     => "def second(x)\n  third(x)\nend",
          "src/c.cr"     => "def third(x)\n  Users.find_by_name(x)\nend",
          "src/users.cr" => users,
        }
        reported.call(SqlInterpolation.new, "first(params[\"name\"])", files).should be_empty
        reported.call(SqlInterpolation.new, "second(params[\"name\"])", files).size.should eq 1
      end

      it "does not follow a parameter that goes through another call" do
        files = {"src/users.cr" => "module Users\n  def self.find_by_name(name)\n    DB.query(\"select * from users where name = \#{quoted(name)}\")\n  end\n\n  def self.quoted(value)\n    \"'\#{value}'\"\n  end\nend"}
        reported.call(low_rule.call, "Users.find_by_name(params[\"name\"])", files).should be_empty
      end

      it "does not follow a list whose elements go through another call" do
        files = {"src/posts.cr" => "module Posts\n  def self.by_tags(tags)\n    DB.query(\"select * from posts where tag in (\#{tags.map { |tag| quoted(tag) }.join(\",\")})\")\n  end\nend"}
        reported.call(low_rule.call, "Posts.by_tags(params[\"tags\"].split(\",\"))", files).should be_empty
      end

      it "does not report values that are not request data" do
        files = {"src/users.cr" => users}
        [
          "Users.find_by_name(\"bob\")",
          "Users.find_by_name(Settings::NAME)",
          "Users.find_by_name(42.to_s)",
          "Users.find_by_name(Digest::SHA256.hexdigest(params[\"name\"]))",
          "digest = Digest::SHA256.hexdigest(params[\"name\"])\nUsers.find_by_name(digest)",
          "Users.find_by_name(user.name)",
        ].each { |code| reported.call(SqlInterpolation.new, code, files).should be_empty }
      end

      it "does not report a parameter with a scalar type" do
        files = {"src/users.cr" => "module Users\n  def self.find_by_id(id : Int32)\n    DB.query(\"select * from users where id = '\#{id}'\")\n  end\nend"}
        reported.call(SqlInterpolation.new, "Users.find_by_id(params[\"id\"])", files).should be_empty
      end

      it "does not report a piece that the method sanitizes" do
        files = {"src/users.cr" => "module Users\n  def self.find_by_name(name)\n    DB.query(\"select * from users where name = '\#{escape_literal(name)}'\")\n  end\nend"}
        reported.call(SqlInterpolation.new, "Users.find_by_name(params[\"name\"])", files).should be_empty
      end

      it "does not index migration files of the project" do
        files = {"src/db/migrations/001_users.cr" => users}
        reported.call(SqlInterpolation.new, "Users.find_by_name(params[\"name\"])", files).should be_empty
      end

      it "does not report in a migration file" do
        source = Ameba::Source.new("Users.find_by_name(params[\"name\"])", "db/migrate/002_more.cr")
        with_project(SqlInterpolation.new, {"src/users.cr" => users}).test(source)
        source.issues.should be_empty
      end

      describe "a parameter that the method overwrites" do
        call = "Users.find_by_name(params[\"name\"])"
        query = "    DB.query(\"select * from users where name = '\#{name}'\")"
        method_with = ->(body : String) { {"src/users.cr" => "module Users\n  def self.find_by_name(name)\n#{body}\n  end\nend"} }

        it "does not report it after an overwrite with a value not derived from it" do
          reported.call(SqlInterpolation.new, call, method_with.call("    name = \"bob\"\n#{query}")).should be_empty
          reported.call(SqlInterpolation.new, call, method_with.call("    name = default_name\n#{query}")).should be_empty
        end

        it "reports it after an overwrite with a value derived from it" do
          reported.call(SqlInterpolation.new, call, method_with.call("    name = name.strip\n#{query}")).size.should eq 1
        end

        it "reports it after a conditional overwrite" do
          reported.call(SqlInterpolation.new, call, method_with.call("    name = \"bob\" if name.empty?\n#{query}")).size.should eq 1
          reported.call(SqlInterpolation.new, call, method_with.call("    unless name\n      name = \"bob\"\n    end\n#{query}")).size.should eq 1
        end

        it "does not report it in the branch that overwrites it" do
          branch = "    if name.empty?\n      name = \"bob\"\n#{query}\n    end"
          reported.call(SqlInterpolation.new, call, method_with.call(branch)).should be_empty
          reported.call(SqlInterpolation.new, call, method_with.call("#{branch}\n#{query}")).size.should eq 1
        end

        it "does not report it in a heredoc after the overwrite" do
          text = "DB.query(<<-SQL)\n  select * from users where name = '\#{name}'\n  SQL"
          reported.call(SqlInterpolation.new, call, method_with.call("name = \"bob\"\n#{text}")).should be_empty
          reported.call(SqlInterpolation.new, call, method_with.call("if short?\nname = \"bob\"\n#{text}\nend")).should be_empty
          reported.call(SqlInterpolation.new, call, method_with.call("name = \"bob\" if short?\n#{text}")).size.should eq 1
        end

        it "reports it after an overwrite with ||=" do
          reported.call(SqlInterpolation.new, call, method_with.call("    name ||= \"bob\"\n#{query}")).size.should eq 1
        end

        it "reports it in a query before the overwrite" do
          reported.call(SqlInterpolation.new, call, method_with.call("#{query}\n    name = \"bob\"")).size.should eq 1
        end

        it "reports it on the right side of its own overwrite" do
          reported.call(SqlInterpolation.new, call, method_with.call("    name = #{query.lstrip}.to_a")).size.should eq 1
        end
      end

      it "takes the file under test from the source" do
        source = Ameba::Source.new("module Users\n  def self.find_by_name(name)\n    DB.query(\"select 1\")\n  end\nend\nUsers.find_by_name(params[\"name\"])", "src/users.cr")
        with_project(SqlInterpolation.new, {"src/users.cr" => users}).test(source)
        source.issues.should be_empty
      end
    end

    describe "values of unknown origin inside a method" do
      it "reports a string parameter at medium confidence only" do
        code = "def find(name : String)\n  db.query(\"select id from users where name = '\#{name}'\")\nend"
        expect_no_issues subject, code
        expect_issue medium, <<-'CRYSTAL', piece_msg: piece_msg
          def find(name : String)
            db.query("select id from users where name = '#{name}'")
                                                         # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "reports a typed list at medium confidence only" do
        expect_no_issues subject, <<-'CRYSTAL'
          def find(list : Array(String))
            db.query("select id from t where id in (#{list.join(",") { |i| "'#{i}'" }})")
          end
          CRYSTAL
        expect_issue medium, <<-'CRYSTAL', list_may_msg: list_may_msg
          def find(list : Array(String))
            db.query("select id from t where id in (#{list.join(",") { |i| "'#{i}'" }})")
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_may_msg}
          end
          CRYSTAL
      end
    end

    describe "the project root" do
      store = "module Users\n  def self.find_by_name(name : String)\n    DB.query(\"select * from users where name = '\#{name}'\")\n  end\nend"
      safe_store = "module Users\n  def self.find_by_name(name : String)\n    DB.query(\"select * from users where name = ?\", name)\n  end\nend"
      call = "Users.find_by_name(params[\"name\"])"
      handler_path = "src/handlers/users.cr"

      issues_in = ->(rule : SqlInterpolation, root : String) do
        source = Ameba::Source.new(call, File.join(root, handler_path), handler_path)
        rule.test(source)
        source.issues.size
      end

      it "reads the files of the root of the source, not of the working directory" do
        with_tempdir(store) do |root|
          issues_in.call(SqlInterpolation.new, root).should eq 1
        end
      end

      it "reads the files of the working directory for a source with an absolute project path" do
        with_tempdir(store) do |root|
          path = File.join(root, handler_path)
          source = Ameba::Source.new(call, path, path)
          Dir.cd(root) { SqlInterpolation.new.test(source) }
          source.issues.size.should eq 1
        end
      end

      it "does not keep the index of a project between rule instances" do
        with_tempdir(safe_store) do |root|
          issues_in.call(SqlInterpolation.new, root).should eq 0
          File.write(File.join(root, "src/users.cr"), store)
          issues_in.call(SqlInterpolation.new, root).should eq 1
        end
      end

      it "reads the files of another root when a rule gets a source of it" do
        with_tempdir(store) do |first|
          with_tempdir(safe_store) do |second|
            rule = SqlInterpolation.new
            issues_in.call(rule, first).should eq 1
            issues_in.call(rule, second).should eq 0
          end
        end
      end
    end

    describe "a member of the parameters that the project declares as a number" do
      files = {"src/task.cr" => "class Settings\n  property weight : Int32\nend"}

      it "is reported, because the type of the parameters is not known" do
        expect_issue with_project(SqlInterpolation.new, files), <<-'CRYSTAL', msg: request_msg
          db.query("select id from tasks where weight = '#{params.weight}'")
                                                         # ^^^^^^^^^^^^^ error: %{msg}
          CRYSTAL
      end
    end
  end
end
