require "../../../spec_helper"

module Ameba::Rule::Security
  describe SqlInterpolation do
    piece_msg = SqlInterpolation::PIECE_MSG
    request_msg = SqlInterpolation::REQUEST_MSG
    request_may_msg = SqlInterpolation::REQUEST_MAY_MSG
    list_msg = SqlInterpolation::LIST_MSG
    list_may_msg = SqlInterpolation::LIST_MAY_MSG
    subject = SqlInterpolation.new
    medium = SqlInterpolation.from_yaml("MinConfidence: Medium")
    sourced = SqlInterpolation.from_yaml("ExtraSources: [current_input]")
    sanitized = SqlInterpolation.from_yaml("Sanitizers: [Shield.wrap]")
    low = SqlInterpolation.from_yaml("MinConfidence: Low")
    ignoring = SqlInterpolation.from_yaml("{IgnoredNames: [label], MinConfidence: Medium}")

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
        expect_issue subject, <<-'CRYSTAL', piece_msg: piece_msg
          def find(name : String)
            db.query("select id from users where name = '#{name}'")
                                                         # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags a nilable string parameter" do
        expect_issue subject, <<-'CRYSTAL', piece_msg: piece_msg
          def find(name : String?)
            db.query("select id from users where name = '#{name}'")
                                                         # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags a string parameter in a heredoc" do
        expect_issue subject, <<-'CRYSTAL', piece_msg: piece_msg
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
        expect_issue subject, <<-'CRYSTAL', piece_msg: piece_msg
          def find(term : String)
            db.query("select id from users where name like '%#{term}%'")
                                                             # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags a quoted piece in a short fragment" do
        expect_issue subject, <<-'CRYSTAL', piece_msg: piece_msg
          def find(name : String)
            clause = "where name = '#{name}'"
                                    # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags SQL words in any case" do
        expect_issue subject, <<-'CRYSTAL', piece_msg: piece_msg
          def find(name : String)
            db.exec("DELETE FROM users WHERE name = '#{name}'")
                                                     # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags insert and update statements" do
        expect_issue subject, <<-'CRYSTAL', piece_msg: piece_msg
          def add(name : String)
            db.exec("insert into users (name) values ('#{name}')")
                                                       # ^^^^ error: %{piece_msg}
            db.exec("update users set name = '#{name}'")
                                              # ^^^^ error: %{piece_msg}
          end
          CRYSTAL
      end

      it "flags each quoted piece" do
        expect_issue subject, <<-'CRYSTAL', piece_msg: piece_msg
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
        expect_issue subject, <<-'CRYSTAL', piece_msg: piece_msg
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
        expect_issue subject, <<-'CRYSTAL', piece_msg: piece_msg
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

    describe "Sanitizers" do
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
        expect_issue subject, <<-'CRYSTAL', list_msg: list_msg
          def find(list : Array(String))
            ids = list.join(",") { |i| "'#{i}'" }
            db.query("select id from t where id in (#{ids})")
                                                    # ^^^ error: %{list_msg}
          end
          CRYSTAL
      end

      it "flags a list reassigned from itself" do
        expect_issue subject, <<-'CRYSTAL', list_msg: list_msg
          def find(filters : Array(String))
            filters = filters.join(",") { |f| "'#{f}'" }
            db.query("select id from t where filter in (#{filters})")
                                                        # ^^^^^^^ error: %{list_msg}
          end
          CRYSTAL
      end

      it "flags a list built inside the string" do
        expect_issue subject, <<-'CRYSTAL', list_msg: list_msg
          def find(list : Array(String))
            query = "select id from t where id in (#{list.join(",") { |i| "'#{i}'" }})"
                                                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_msg}
          end
          CRYSTAL
      end

      it "flags a list built with map and join" do
        expect_issue subject, <<-'CRYSTAL', list_msg: list_msg
          def find(list : Array(String))
            db.query("select id from t where id in (#{list.map { |i| "'#{i}'" }.join(",")})")
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_msg}
          end
          CRYSTAL
      end

      it "flags a mapped list held in a local" do
        expect_issue subject, <<-'CRYSTAL', list_msg: list_msg
          def find(list : Array(String))
            quoted = list.map { |i| "'#{i}'" }
            db.query("select id from t where id in (#{quoted.join(",")})")
                                                    # ^^^^^^^^^^^^^^^^ error: %{list_msg}
          end
          CRYSTAL
      end

      it "flags a list in a lowercase fragment" do
        expect_issue subject, <<-'CRYSTAL', list_msg: list_msg
          def find(ids : Array(String))
            query = "select a"
            query += " and id in (#{ids.join(",") { |i| "'#{i}'" }})"
                                  # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_msg}
          end
          CRYSTAL
      end

      it "flags a list with wildcards around the elements" do
        expect_issue subject, <<-'CRYSTAL', list_msg: list_msg
          def find(list : Array(String))
            ids = list.join(",") { |i| "'%#{i}%'" }
            db.query("select id from t where id in (#{ids})")
                                                    # ^^^ error: %{list_msg}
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
        expect_issue subject, <<-'CRYSTAL', list_msg: list_msg
          def find(names : Array(String))
            picked = names.reject(&.empty?)
            ids = picked.join(",") { |i| "'#{i}'" }
            db.query("select id from t where id in (#{ids})")
                                                    # ^^^ error: %{list_msg}
          end
          CRYSTAL
      end

      it "flags lists from other string collection parameters" do
        %w[Enumerable Indexable Set Iterator].each do |type|
          expect_issue subject, <<-CRYSTAL, list_msg: list_msg
            def find(list : #{type}(String))
              db.query("select id from t where id in (\#{list.join(",") { |i| "'\#{i}'" }})")
                                                      # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_msg}
            end
            CRYSTAL
        end
      end

      it "flags a list from a nilable string collection parameter" do
        expect_issue subject, <<-'CRYSTAL', list_msg: list_msg
          def find(list : Array(String)?)
            db.query("select id from t where id in (#{list.join(",") { |i| "'#{i}'" }})")
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_msg}
          end

          def other(list : Array(String) | Nil)
            db.query("select id from t where id in (#{list.join(",") { |i| "'#{i}'" }})")
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_msg}
          end
          CRYSTAL
      end

      it "flags a list from a splat of strings" do
        expect_issue subject, <<-'CRYSTAL', list_msg: list_msg
          def find(*names : String)
            db.query("select id from t where id in (#{names.join(",") { |i| "'#{i}'" }})")
                                                    # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{list_msg}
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
  end
end
