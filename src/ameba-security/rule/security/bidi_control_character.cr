module Ameba::Rule::Security
  # A rule that disallows bidirectional control characters in source text.
  #
  # These characters change the order in which an editor shows the text around
  # them, so a reviewer can read other code than the compiler does.
  #
  # - High: an embedding, override or isolate character (U+202A to U+202E,
  #   U+2066 to U+2069).
  #
  # The marks U+200E, U+200F and U+061C are not reported. A character with no
  # text after it on its line is not reported either: it has nothing to reorder.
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
      min_confidence :high, as: Confidence
    end

    MSG = "Bidirectional control character hides the real order of the code; remove it or write it as an escape such as `\\u{202E}`"

    CONTROL_RANGES = {0x202A..0x202E, 0x2066..0x2069}

    protected def examine(source : Source) : Nil
      return if source.code.ascii_only?

      source.code.each_line.with_index do |line, index|
        next unless column = reordering_column(line)

        report(source, {index + 1, column + 1}, MSG, Confidence::High)
      end
    end

    # The first control character of the line, when text follows that it can reorder.
    private def reordering_column(line : String) : Int32?
      column = line.each_char.index { |char| control?(char) }
      column if column && line.each_char.skip(column).any? { |char| !control?(char) && !char.whitespace? }
    end

    private def control?(char : Char) : Bool
      CONTROL_RANGES.any?(&.includes?(char.ord))
    end
  end
end
