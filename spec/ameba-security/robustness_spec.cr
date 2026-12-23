require "../spec_helper"

ROBUSTNESS_STATEMENTS = {
  "mutual assignment"                               => ["a = b", "b = a", "File.read(a)"],
  "self assignment"                                 => ["a = \"x\"", "a = a", "File.read(a)"],
  "self or assignment"                              => ["a = \"x\"", "a ||= a", "File.read(a)"],
  "swap"                                            => ["a = IO::Memory.new", "b = IO::Memory.new", "a, b = b, a", "a.gets_to_end"],
  "swap inside a block"                             => ["a = \"x\"", "b = \"y\"", "[1].each { a, b = b, a }", "File.read(a)"],
  "rotation of three"                               => ["a = \"x\"", "b = \"y\"", "c = \"z\"", "a, b, c = b, c, a", "File.read(a)"],
  "interpolation of itself"                         => ["path = \"x\"", "path = \"\#{path}/x\"", "File.read(path)"],
  "call on itself"                                  => ["value = \"x\"", "value = value.strip", "File.read(value)"],
  "request value swapped"                           => ["a = params[\"x\"]", "b = a", "a, b = b, a", "File.read(a)"],
  "append to itself"                                => ["path = \"x\"", "path += path", "path << path", "File.read(path)"],
  "dense mutual assignments"                        => ["a = b + c + d + e + f", "b = a + c + d + e + f", "c = a + b + d + e + f", "d = a + b + c + e + f", "e = a + b + c + d + f", "f = a + b + c + d + e", "a = b + c + d + e + f", "b = a + c + d + e + f", "c = a + b + d + e + f", "d = a + b + c + e + f", "e = a + b + c + d + f", "f = a + b + c + d + e", "File.read(a)", "system(\"ls \#{a}\")", "db.query(\"select 1 where x = '\#{a}'\")", "redirect_to a", "\"<b>\#{a}</b>\"", "Regex.new(a)"],
  "quoted list assigned from itself"                => ["items = \"x\"", "other = items", "items = other", "db.query(\"select 1 where id in (\#{items.join(\",\")})\")", "db.query(\"select 1 where id in (\#{other.map { |i| \"'\#{i}'\" }.join(\",\")})\")"],
  "swap of two variables twice"                     => ["a = \"x\"", "b = \"y\"", "a, b = b, a", "b, a = a, b", "system(\"ls \#{a}\")"],
  "calls into project methods that call each other" => ["one(params[\"x\"])", "Looper.again(params[\"x\"])", "two(a)", "Looper.again(one(a))"],
}

ROBUSTNESS_DEFINITIONS = {
  "request body pipe" => [
    "def pipe(a, b)",
    "  input = IO::Memory.new",
    "  output = IO::Memory.new",
    "  input, output = output, input",
    "  input.gets_to_end",
    "end",
  ],
  "request body pipe with an overload" => [
    "def pipe(x)",
    "  input = IO::Memory.new",
    "  output = IO::Memory.new",
    "  input, output = output, input",
    "  input.gets_to_end",
    "end",
    "",
    "def pipe(io : IO, x)",
    "  io << pipe(x)",
    "end",
  ],
  "swap of two instance variables" => [
    "def run",
    "  @a = \"x\"",
    "  @b = \"y\"",
    "  @a, @b = @b, @a",
    "  File.read(@a)",
    "end",
  ],
  "own accessor assigned from itself" => [
    "getter params",
    "",
    "def run",
    "  @params = params",
    "  File.read(params[\"file\"])",
    "end",
  ],
  "typed own accessor assigned from itself" => [
    "getter params : Hash(String, String)",
    "",
    "def run",
    "  @params = params",
    "  File.read(params[\"file\"])",
    "end",
  ],
  "method that calls itself" => [
    "def run(name)",
    "  File.read(run(name))",
    "end",
  ],
  "method that calls itself without arguments" => [
    "def params",
    "  params",
    "end",
    "",
    "def run",
    "  File.read(params[\"file\"])",
    "end",
  ],
  "method that calls itself and passes a value into SQL" => [
    "def run(x)",
    "  run(x)",
    "  db.query(\"select 1 where a = '\#{x}'\")",
    "end",
  ],
  "methods that call each other and pass a value into SQL" => [
    "def one(x)",
    "  two(x)",
    "  db.query(\"select 1 where a = '\#{x}'\")",
    "end",
    "",
    "def two(x)",
    "  one(x)",
    "  system(\"ls \#{x}\")",
    "end",
  ],
  "double splat argument named like request data" => [
    "def where(**params)",
    "  params.each do |key, value|",
    "    db.query(\"select 1 where \#{key} = 1\")",
    "    File.read(params[key])",
    "    where(**params)",
    "  end",
    "end",
  ],
  "methods that call each other" => [
    "def one",
    "  two",
    "end",
    "",
    "def two",
    "  system(\"ls \#{one}\")",
    "end",
  ],
}

ROBUSTNESS_PROJECT = {
  "src/loop_one.cr" => "def one(x)\n  two(x)\n  db.query(\"select 1 where a = '\#{x}'\")\nend",
  "src/loop_two.cr" => "def two(x)\n  one(x)\n  Looper.again(x)\nend",
  "src/looper.cr"   => "module Looper\n  def self.again(x)\n    two(x)\n    again(x)\n    db.query(\"select 1 where a = '\#{x}'\")\n  end\nend",
}

ROBUSTNESS_BYTES = {
  "SQL text"                        => %q(db.query("select \x89 from t where a = '#{name}'")),
  "a character written as bytes"    => %q(puts "\xE2\x82\xAC charged to #{name}"),
  "HTML text before a value"        => %q(page = "<b>\x89" + name),
  "a redirect target"               => %q(redirect_to "\x89/" + params["next"]),
  "the address of an HTTP request"  => %q(HTTP::Client.get("\x89/" + params["id"])),
  "a shell command"                 => %q(Process.run("\x89/sh", ["-c", command])),
  "a shell command with a NUL byte" => %q(Process.run("ls\0", ["-l"])),
  "an argument of a shell command"  => %q(Process.run("sh", ["\x89", "-c", command])),
  "an ENV key"                      => %q(key = ENV["\x89"]? || "x"),
  "a hash key in a comparison"      => %q(valid = data["\x89"] == other),
  "the regex of a host check"       => %q(host.matches?(Regex.new("\x89"))),
  "a header name in a length check" => %q(request.body.not_nil!.gets_to_end if request.headers["\x89"].to_i < 10),
  "a file mode"                     => %q(File.open("x", "\x89")),
  "a route path"                    => %q(class Show; get("/users/:\x89") { id }; end),
}

private def robustness_sources : Hash(String, String)
  sources = Hash(String, String).new
  ROBUSTNESS_STATEMENTS.each do |name, lines|
    sources["#{name} at the top level"] = lines.join('\n')
    sources["#{name} in a method"] = "class Sample\n  def run(params)\n#{lines.map { |line| "    #{line}" }.join('\n')}\n  end\nend"
  end
  ROBUSTNESS_DEFINITIONS.each do |name, lines|
    sources["#{name} at the top level"] = lines.join('\n')
    sources["#{name} in a class"] = "class Sample\n#{lines.map { |line| line.empty? ? line : "  #{line}" }.join('\n')}\nend"
  end
  sources
end

private def robustness_rules : Array(Ameba::Rule::Base)
  {% begin %}
    [
      {% for rule in Ameba::Rule::Security::Base.all_subclasses.reject(&.abstract?) %}
        {{ rule }}.from_yaml("MinConfidence: Low").tap(&.project = project_of(ROBUSTNESS_PROJECT)).as(Ameba::Rule::Base),
      {% end %}
    ] of Ameba::Rule::Base
  {% end %}
end

describe "Security rules on values that are assigned from each other" do
  robustness_rules.each do |rule|
    robustness_sources.each do |name, code|
      it "finishes #{rule.class.name.split("::").last} on #{name}" do
        rule.test(Ameba::Source.new(code, "src/sample.cr"))
      end
    end
  end
end

describe "Security rules on literal text with a NUL byte or with bytes that are not valid UTF-8" do
  rules = robustness_rules

  ROBUSTNESS_BYTES.each do |name, code|
    it "finish on #{name}" do
      source = Ameba::Source.new(code, "src/sample.cr")
      rules.each(&.test(source))
    end
  end
end
