module Ameba::Security::Flow
  def self.constant_named?(node : Crystal::ASTNode?, name : String, frame : Frame) : Bool
    frame.constants.named?(node, name)
  end
end
