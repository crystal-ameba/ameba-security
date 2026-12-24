module Ameba::Security::Flow
  # Knows which files hold a word, so that nobody has to look into every file for each name.
  class WordIndex
    @paths = Hash(UInt64, Array(String)).new

    def add(path : String, text : String) : Nil
      bytes = text.to_slice
      start = 0
      bytes.each_with_index do |byte, index|
        next if word_byte?(byte)

        add_word(path, bytes[start...index]) if index > start
        start = index + 1
      end
      add_word(path, bytes[start..]) if start < bytes.size
    end

    def paths(word : String) : Array(String)
      @paths[word.to_slice.hash]? || Array(String).new
    end

    private def add_word(path : String, word : Bytes) : Nil
      paths = @paths[word.hash] ||= Array(String).new
      paths << path unless paths.last?.same?(path)
    end

    private def word_byte?(byte : UInt8) : Bool
      byte.unsafe_chr.ascii_alphanumeric? || byte === '_'
    end
  end
end
