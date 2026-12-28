module Ameba::Rule::Security
  # A rule that disallows ciphers that are weak by design.
  #
  # ECB mode encrypts equal blocks of plain text to equal blocks of cipher
  # text. DES, Triple DES, RC2, RC5, IDEA, Blowfish and CAST work on 64-bit
  # blocks, and RC4 has known breaks. Which ciphers are weak is security knowledge, not part of the
  # Crystal documentation: the names follow the OpenSSL cipher list and are
  # compared as whole parts of the name (`des`, `des3`, `rc2-cbc`, `ecb`).
  # The name may be a string literal, a constant of the same file that holds
  # one, or the branches of a ternary, and may be given as `name:`. Weak
  # names are reported at high confidence, so they show with default settings.
  #
  # The rule is disabled by default, see Accuracy in the README.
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
      min_confidence :high, as: Confidence
      enabled false
      extra_weak_ciphers [] of String, as: Array(String)
      allowed_ciphers [] of String, as: Array(String)
    end

    MSG = "`%s` is a weak cipher; use `aes-256-gcm`"

    CIPHER_CONSTRUCTOR = Flow::CallPattern.parse("OpenSSL::Cipher.new")
    NAME_ARGUMENT      = "name"
    PART_SEPARATOR     = '-'
    WEAK_MODE          = "ecb"
    WEAK_ALGORITHMS    = %w[des des3 desx rc2 rc4 rc5 idea bf blowfish cast cast5]

    protected def examine(source : Source) : Nil
      Flow::Visitor.walk(source.ast, Scan.new(self, source))
    end

    protected def weak?(name : String) : Bool
      folded = name.downcase
      return false if allowed_ciphers.any? { |allowed| allowed.downcase == folded }

      parts = folded.split(PART_SEPARATOR)
      parts.first?.in?(WEAK_ALGORITHMS) || parts.includes?(WEAK_MODE) || extra_weak_ciphers.any? { |extra| extra.downcase == folded }
    end

    protected def report_cipher(source : Source, node : Crystal::ASTNode, name : String) : Nil
      report(source, node, MSG % name, Confidence::High)
    end

    private class Scan
      include Flow::Listener

      def initialize(@rule : WeakCipher, @source : Source)
      end

      def on_node(node : Crystal::ASTNode, frame : Flow::Frame) : Nil
        return unless node.is_a?(Crystal::Call) && CIPHER_CONSTRUCTOR.matches?(node, frame)
        return unless argument = name_argument(node)
        return unless name = literal_names(argument, frame).find { |candidate| @rule.weak?(candidate) }

        @rule.report_cipher(@source, node, name)
      end

      private def name_argument(call : Crystal::Call) : Crystal::ASTNode?
        named = call.named_args.try(&.find { |arg| arg.name == NAME_ARGUMENT })
        named ? named.value : call.args.first?
      end

      private def literal_names(argument : Crystal::ASTNode, frame : Flow::Frame) : Array(String)
        case literal = frame.constants.resolve(argument)
        when Crystal::StringLiteral then [literal.value]
        when Crystal::If            then literal_names(literal.then, frame) + literal_names(literal.else, frame)
        else                             Array(String).new
        end
      end
    end
  end
end
