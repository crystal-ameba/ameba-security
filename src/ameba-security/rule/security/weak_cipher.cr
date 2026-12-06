module Ameba::Rule::Security
  # A rule that disallows ciphers that are weak by design.
  #
  # ECB mode encrypts equal blocks of plain text to equal blocks of cipher
  # text, and DES, RC2, RC4, Blowfish and CAST have short blocks or known
  # breaks. Only names written as a string literal, or as a constant of the
  # same file that holds one, are checked.
  #
  # For example, this is considered invalid:
  #
  # ```
  # cipher = OpenSSL::Cipher.new("aes-128-ecb")
  # cipher = OpenSSL::Cipher.new("des-ede3-cbc")
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # cipher = OpenSSL::Cipher.new("aes-256-gcm")
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/WeakCipher:
  #   Enabled: true
  #   MinConfidence: High
  #   ExtraWeakCiphers: []
  #   AllowedCiphers: []
  # ```
  #
  # Reference: [CWE-327](https://cwe.mitre.org/data/definitions/327.html)
  class WeakCipher < Base
    properties do
      since_version "0.1.0"
      description "Disallows ciphers that are weak by design"
      extra_weak_ciphers [] of String, as: Array(String)
      allowed_ciphers [] of String, as: Array(String)
    end

    MSG = "`%s` is a weak cipher; use `aes-256-gcm`"

    CIPHER_CONSTRUCTOR = Flow::CallPattern.parse("OpenSSL::Cipher.new")
    WEAK_SUFFIX        = "-ecb"
    WEAK_PREFIXES      = %w[des rc2 rc4 bf- blowfish cast]

    protected def examine(source : Source) : Nil
      Flow::Visitor.walk(source.ast, Scan.new(self, source, Flow::ConstantTable.of(source.ast)))
    end

    protected def weak?(name : String) : Bool
      folded = name.downcase
      return false if allowed_ciphers.any? { |allowed| allowed.downcase == folded }

      folded.ends_with?(WEAK_SUFFIX) || WEAK_PREFIXES.any? { |prefix| folded.starts_with?(prefix) } || extra_weak_ciphers.any? { |extra| extra.downcase == folded }
    end

    protected def report_cipher(source : Source, node : Crystal::ASTNode, name : String) : Nil
      report(source, node, MSG % name, Confidence::High)
    end

    private class Scan
      include Flow::Listener

      def initialize(@rule : WeakCipher, @source : Source, @constants : Flow::ConstantTable)
      end

      def on_node(node : Crystal::ASTNode, frame : Flow::Frame) : Nil
        return unless node.is_a?(Crystal::Call) && CIPHER_CONSTRUCTOR.matches?(node)
        return unless name = literal_name(node.args.first?)
        return unless @rule.weak?(name)

        @rule.report_cipher(@source, node, name)
      end

      private def literal_name(argument : Crystal::ASTNode?) : String?
        return unless argument

        literal = @constants.resolve(argument)
        literal.value if literal.is_a?(Crystal::StringLiteral)
      end
    end
  end
end
