module Ameba::Security::Flow
  def self.statements(body : Crystal::ASTNode) : Array(Crystal::ASTNode)
    body.is_a?(Crystal::Expressions) ? body.expressions : [body]
  end
end
