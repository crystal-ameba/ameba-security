module Ameba::Rule::Security
  abstract class Base < Ameba::Rule::Base
    alias Flow = Ameba::Security::Flow
    alias Confidence = Ameba::Security::Confidence
    alias Support = Ameba::Security::Support

    macro inherited
      @[YAML::Field(key: "MinConfidence")]
      property min_confidence : Ameba::Security::Confidence = Ameba::Security::Confidence::High
    end

    NON_PRODUCTION_FOLDERS = %w[spec test tests e2e examples example samples sample bench benchmark benchmarks]
    SOURCE_FOLDER          = "src"

    abstract def min_confidence : Confidence

    def self.default_severity : Ameba::Severity
      Ameba::Severity::Warning
    end

    def test(source : Source)
      examine(source) unless non_production?(source)
    end

    def test(source : Source, node : Crystal::ASTNode, frame : Flow::Frame)
    end

    protected def examine(source : Source) : Nil
      Flow::Visitor.new(source.ast, helper_index(source.ast)) do |node, frame|
        test(source, node, frame)
      end
    end

    protected def non_production?(source : Source) : Bool
      return true if source.spec?

      folder = folder_names(source).find { |name| name == SOURCE_FOLDER || name.in?(NON_PRODUCTION_FOLDERS) }
      !folder.nil? && folder != SOURCE_FOLDER
    end

    protected def folder_names(source : Source) : Array(String)
      Path[source.fullpath].relative_to(Dir.current).parts[0...-1]
    end

    protected def helper_index(ast : Crystal::ASTNode) : Flow::HelperIndex
      Flow::HelperIndex.empty
    end

    protected def traced_confidence(
      tracer : Flow::Tracer,
      node : Crystal::ASTNode,
      frame : Flow::Frame,
      direct : Confidence = Confidence::High,
    ) : Confidence?
      reach = tracer.reach(node, frame)
      return unless reach

      reach.direct ? direct : direct.lower
    end

    protected def report(source : Source, node : Crystal::ASTNode, message : String, confidence : Confidence) : Nil
      return if confidence < min_confidence
      return if reported?(source, node)

      source.add_issue(self, node, message)
    end

    protected def report(source : Source, position : {Int32, Int32}, message : String, confidence : Confidence) : Nil
      return if confidence < min_confidence

      source.add_issue(self, position, position, message)
    end

    private def reported?(source : Source, node : Crystal::ASTNode) : Bool
      source.issues.any? { |issue| issue.rule == self && issue.location == node.location }
    end
  end
end
