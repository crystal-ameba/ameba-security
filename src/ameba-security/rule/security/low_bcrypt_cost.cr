module Ameba::Rule::Security
  # A rule that disallows a bcrypt cost that is too low for password hashing.
  #
  # The cost sets how slow `Crypto::Bcrypt` is, and its documentation says to
  # use the highest cost the application can bear. The default `MinCost` is 10,
  # the lowest work factor that the OWASP password storage guidance accepts for
  # bcrypt; the `DEFAULT_COST` of the standard library is 11 (valid costs are 4
  # to 31). Only a
  # cost written as a number literal, or as a constant of the same file that
  # holds one, is checked. A cost below the minimum is reported at high
  # confidence, so it shows with default settings.
  #
  # For example, this is considered invalid:
  #
  # ```
  # hash = Crypto::Bcrypt::Password.create(password, cost: 4)
  # ```
  #
  # And has to be written as the following:
  #
  # ```
  # hash = Crypto::Bcrypt::Password.create(password, cost: Crypto::Bcrypt::DEFAULT_COST)
  # ```
  #
  # YAML configuration example:
  #
  # ```
  # Security/LowBcryptCost:
  #   Enabled: true
  #   MinConfidence: High
  #   MinCost: 10
  # ```
  #
  # Reference: [CWE-916](https://cwe.mitre.org/data/definitions/916.html)
  #
  # Docs: [Crypto::Bcrypt](https://crystal-lang.org/api/latest/Crypto/Bcrypt.html), [Crypto::Bcrypt::Password](https://crystal-lang.org/api/latest/Crypto/Bcrypt/Password.html), [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
  class LowBcryptCost < Base
    properties do
      since_version "0.1.0"
      description "Disallows a bcrypt cost that is too low for password hashing"
      min_cost 10
    end

    MSG = "Bcrypt cost %d is too low for password hashing; use %d or more"

    COST_ARGUMENT = "cost"
    COST_CALLS    = {
      Flow::CallPattern.parse("Crypto::Bcrypt::Password.create") => 1,
      Flow::CallPattern.parse("Crypto::Bcrypt.new")              => 2,
      Flow::CallPattern.parse("Crypto::Bcrypt.hash_secret")      => 1,
    }

    protected def examine(source : Source) : Nil
      Flow::Visitor.walk(source.ast, Scan.new(self, source))
    end

    protected def report_cost(source : Source, node : Crystal::ASTNode, cost : Int64) : Nil
      return unless cost < min_cost

      report(source, node, MSG % {cost, min_cost}, Confidence::High)
    end

    private class Scan
      include Flow::Listener

      def initialize(@rule : LowBcryptCost, @source : Source)
      end

      def on_node(node : Crystal::ASTNode, frame : Flow::Frame) : Nil
        return unless node.is_a?(Crystal::Call)
        return unless position = cost_position(node, frame)
        return unless argument = cost_argument(node, position)
        return unless cost = literal_cost(argument, frame)

        @rule.report_cost(@source, argument, cost)
      end

      private def cost_position(call : Crystal::Call, frame : Flow::Frame) : Int32?
        COST_CALLS.find { |pattern, _| pattern.matches?(call, frame) }.try(&.last)
      end

      private def cost_argument(call : Crystal::Call, position : Int32) : Crystal::ASTNode?
        named = call.named_args.try(&.find { |arg| arg.name == COST_ARGUMENT })
        named ? named.value : call.args[position]?
      end

      private def literal_cost(argument : Crystal::ASTNode, frame : Flow::Frame) : Int64?
        literal = frame.constants.resolve(argument)
        literal.value.to_i64? if literal.is_a?(Crystal::NumberLiteral)
      end
    end
  end
end
