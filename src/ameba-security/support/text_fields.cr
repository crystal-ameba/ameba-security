require "./html_safety"

module Ameba::Security::Support::TextFields
  include HtmlSafety

  macro text_field_properties(&block)
    html_safety_properties do
      {{ block.body }}
      text_field_names ["name", "title", "description", "display_name", "message", "error", "flash", "comment", "bio"] of String, as: Array(String)
    end
  end

  abstract def text_field_names : Array(String)

  protected def text_field?(expression : Crystal::ASTNode) : Bool
    return text_field?(expression.left) || text_field?(expression.right) if expression.is_a?(Crystal::Or)

    final_name(expression).try(&.in?(text_field_names)) || false
  end

  protected def member_text_field?(expression : Crystal::ASTNode) : Bool
    return member_text_field?(expression.left) || member_text_field?(expression.right) if expression.is_a?(Crystal::Or)

    text_field?(expression) && object_member?(expression)
  end

  private def object_member?(expression : Crystal::ASTNode) : Bool
    member = strip_pass_through(expression)
    return false unless member.is_a?(Crystal::Call) && (receiver = member.obj)

    !constant_chain?(receiver)
  end

  private def constant_chain?(node : Crystal::ASTNode) : Bool
    while node.is_a?(Crystal::Call) && node.args.empty? && (receiver = node.obj)
      node = receiver
    end
    node.is_a?(Crystal::Path)
  end
end
