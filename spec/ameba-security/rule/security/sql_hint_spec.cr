require "../../../spec_helper"

private REQUEST_PIECE = "\#{params[\"v\"]}"

private FORMS = {
  "select and from"                         => "\"select * from t where id = #{REQUEST_PIECE}\"",
  "upper case words"                        => "\"SELECT * FROM t WHERE id = #{REQUEST_PIECE}\"",
  "select split by interpolation"           => "\"select \#{cols} from t where id = #{REQUEST_PIECE}\"",
  "select split by a heredoc"               => "<<-SQL\n  select *\n    from t\n   where id = #{REQUEST_PIECE}\n  SQL",
  "select split by continuation"            => "\"select a \\\n   from t where id = #{REQUEST_PIECE}\"",
  "keywords after escapes"                  => "\"select *\\nfrom t\\nwhere id = #{REQUEST_PIECE}\"",
  "insert into"                             => "\"insert into t (a) values (#{REQUEST_PIECE})\"",
  "insert into split by an escape"          => "\"insert\\ninto t (a) values (#{REQUEST_PIECE})\"",
  "insert into split by a byte escape"      => "\"insert\\x20into t (a) values (#{REQUEST_PIECE})\"",
  "insert into split by a unicode escape"   => "\"insert\\u{20 20}into t (a) values (#{REQUEST_PIECE})\"",
  "insert into split into two literals"     => "\"insert \" \\\n  \"into t (a) values (#{REQUEST_PIECE})\"",
  "update and set"                          => "\"update t set a = #{REQUEST_PIECE}\"",
  "update split by interpolation"           => "\"update \#{table} set a = #{REQUEST_PIECE}\"",
  "delete from"                             => "\"delete from t where a = #{REQUEST_PIECE}\"",
  "delete from after an escape"             => "\"delete\\nfrom t where a = #{REQUEST_PIECE}\"",
  "where and a comparison"                  => "\"x where a = #{REQUEST_PIECE}\"",
  "where with a comparison on a later line" => "<<-SQL\n  x where\n  a < #{REQUEST_PIECE}\n  SQL",
  "in and a parenthesis"                    => "\"x id in (#{REQUEST_PIECE})\"",
  "in after an escape"                      => "\"x\\nin (#{REQUEST_PIECE})\"",
  "in split into two literals"              => "\"id in \" \\\n  \"(#{REQUEST_PIECE})\"",
  "in with a space before the parenthesis"  => "\"x in   (#{REQUEST_PIECE})\"",
  "in after an interpolated word"           => "\"id \#{negation}in (#{REQUEST_PIECE})\"",
  "show and like"                           => "\"show tables like '#{REQUEST_PIECE}'\"",
  "show and like around a split word"       => "\"show ta\\\n  bles like #{REQUEST_PIECE}\"",
  "show and like around an escaped letter"  => "\"show t\\u{61}bles\\tlike #{REQUEST_PIECE}\"",
  "show and like around another literal"    => "\"show \#{\"tables\"} like #{REQUEST_PIECE}\"",
  "show and like after another show"        => "\"show \\\n  show tables like #{REQUEST_PIECE}\"",
  "values and a quote"                      => "\"x values ('#{REQUEST_PIECE}')\"",
  "values and an escaped quote"             => "\"x values (\\'#{REQUEST_PIECE}\\')\"",
  "a piece quoted after like"               => "\"where name like '#{REQUEST_PIECE}'\"",
  "a piece quoted after ilike"              => "\"and name ilike '#{REQUEST_PIECE}'\"",
}

module Ameba::Rule::Security
  describe "The text hint of SqlInterpolation" do
    hint = SqlInterpolation::HELPER_OPTIONS.hint || raise "no hint"
    rule = without_files(SqlInterpolation.from_yaml("MinConfidence: Low"))

    FORMS.each do |name, form|
      code = form.starts_with?("<<-") ? "db.query(#{form.lines.first})\n#{form.lines[1..].join("\n")}" : "db.query(#{form})"

      it "is implied by the SQL test for #{name}" do
        source = Ameba::Source.new(code, "src/sample.cr")
        rule.test(source)
        source.issues.should_not be_empty
        hint.matches?(code).should be_true
      end
    end

    it "does not match code without an interpolation" do
      hint.matches?("db.query(\"select * from t where id = 1\")").should be_false
    end

    it "does not match code without SQL words" do
      hint.matches?("puts \"hello \#{name}\"\nitems.join(\", \")").should be_false
    end

    it "reads a long file that repeats show" do
      hint.matches?("page = \"\#{name}\"\n#{"show item\n" * 5_000}").should be_false
    end

    it "does not match a list call that only looks like in" do
      hint.matches?("puts \"x \#{items.join(\",\")}\"\nmain(1)").should be_false
    end
  end
end
