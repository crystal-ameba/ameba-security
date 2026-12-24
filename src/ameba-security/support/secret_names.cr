module Ameba::Security::Support
  module SecretNames
    DEFAULT_SECRET_WORDS = %w[
      secret password passwd pwd pass token api_key apikey private_key secret_key signing_key
      encryption_key access_key master_key credential credentials salt key_base
    ]

    DEFAULT_QUALIFIER_WORDS = %w[
      ttl max limit prefix format url path file name header type kind id size length count
      email issuer audience
    ]

    EXTENSION_PREFIX = '.'

    def self.words(text : String) : Array(String)
      text
        .scrub
        .gsub(/([a-z0-9])([A-Z])/, "\\1_\\2")
        .gsub(/([A-Z]+)([A-Z][a-z])/, "\\1_\\2")
        .downcase
        .split(/[^a-z0-9]+/, remove_empty: true)
    end

    class Matcher
      alias Pattern = {String, Array(String)}

      @secrets : Array(Pattern)
      @qualifiers : Array(Pattern)

      def initialize(secrets : Enumerable(String), qualifiers : Enumerable(String) = Array(String).new)
        @secrets = patterns(secrets)
        @qualifiers = patterns(qualifiers)
      end

      def secret?(name : String) : Bool
        includes?(name, @secrets) && !ends_with?(name, @qualifiers)
      end

      def named?(name : String, entries : Enumerable(String)) : Bool
        includes?(name, patterns(entries))
      end

      def qualified?(name : String) : Bool
        ends_with?(name, @qualifiers)
      end

      private def patterns(entries : Enumerable(String)) : Array(Pattern)
        entries.map { |entry| {entry.downcase, SecretNames.words(entry)} }
      end

      private def includes?(name : String, patterns : Array(Pattern)) : Bool
        words = SecretNames.words(name)
        patterns.any? { |(entry, entry_words)| extension?(entry) ? extension_match?(name, entry) : contains?(words, entry_words) }
      end

      private def ends_with?(name : String, patterns : Array(Pattern)) : Bool
        words = SecretNames.words(name)
        patterns.any? { |(entry, entry_words)| extension?(entry) ? extension_match?(name, entry) : suffix?(words, entry_words) }
      end

      private def extension?(entry : String) : Bool
        entry.starts_with?(EXTENSION_PREFIX)
      end

      private def extension_match?(name : String, entry : String) : Bool
        name.downcase.ends_with?(entry)
      end

      private def contains?(words : Array(String), entry_words : Array(String)) : Bool
        return false if entry_words.empty? || entry_words.size > words.size

        (0..words.size - entry_words.size).any? { |start| words[start, entry_words.size] == entry_words }
      end

      private def suffix?(words : Array(String), entry_words : Array(String)) : Bool
        return false if entry_words.empty? || entry_words.size > words.size

        words.last(entry_words.size) == entry_words
      end
    end
  end
end
