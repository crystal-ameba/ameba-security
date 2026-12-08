module Ameba::Rule::Security
  # A rule that disallows bidirectional control characters in source text.
  #
  # These characters change the order in which an editor shows the text around
  # them, so a reviewer can read other code than the compiler does. The parser
  # still accepts them in comments, strings, characters, heredocs, symbols,
  # regular expressions, percent literals and identifiers.
  #
  # The reported set is the embedding, override and isolate characters
  # (U+202A to U+202E and U+2066 to U+2069). The left-to-right and
  # right-to-left marks (U+200E, U+200F) and the Arabic letter mark (U+061C)
  # are not reported. Findings have high confidence, so they show with default
  # settings.
  #
  # For example, this is considered invalid, where `<U+202E>` stands for the character itself:
  #
  # ```
  # access = "user<U+202E> nimda"
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # access = "user\u{202E} nimda"
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/BidiControlCharacter:
  #   Enabled: true
  #   MinConfidence: High
  # ```
  #
  # Reference: [CWE-94](https://cwe.mitre.org/data/definitions/94.html)
  class BidiControlCharacter < Base
    properties do
      since_version "0.1.0"
      description "Disallows bidirectional control characters in source text"
    end

    MSG = "Bidirectional control character hides the real order of the code; remove it or write it as an escape such as `\\u{202E}`"

    CONTROL_RANGES = {0x202A..0x202E, 0x2066..0x2069}

    protected def examine(source : Source) : Nil
      source.lines.each_with_index do |line, index|
        next unless column = first_control_column(line)

        report(source, {index + 1, column + 1}, MSG, Confidence::High)
      end
    end

    private def first_control_column(line : String) : Int32?
      line.each_char_with_index do |char, column|
        return column if control?(char)
      end
    end

    private def control?(char : Char) : Bool
      CONTROL_RANGES.any?(&.includes?(char.ord))
    end
  end
end
