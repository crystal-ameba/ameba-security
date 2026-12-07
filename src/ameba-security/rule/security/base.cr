module Ameba::Rule::Security
  abstract class Base < Ameba::Rule::Base
    alias Flow = Ameba::Security::Flow
    alias Confidence = Ameba::Security::Confidence
    alias Support = Ameba::Security::Support
    alias ProductionPath = Ameba::Security::ProductionPath

    DOCUMENTATION_URL = "https://github.com/crystal-ameba/ameba-security/blob/main/src/ameba-security/rule/security/%s.cr"

    macro inherited
      @[YAML::Field(key: "MinConfidence")]
      property min_confidence : Ameba::Security::Confidence = Ameba::Security::Confidence::High

      macro finished
        def self.documentation_url : String
          DOCUMENTATION_URL % {{ @type.name.split("::").last.underscore }}
        end
      end
    end

    @[YAML::Field(ignore: true)]
    @project : Flow::Project?

    @[YAML::Field(ignore: true)]
    @shared_helpers : Flow::SharedHelpers?

    abstract def min_confidence : Confidence

    def self.default_severity : Ameba::Severity
      Ameba::Severity::Warning
    end

    def test(source : Source)
      examine(source) unless non_production?(source)
    end

    def project=(@project : Flow::Project?)
    end

    def test(source : Source, node : Crystal::ASTNode, frame : Flow::Frame)
    end

    protected def examine(source : Source) : Nil
      Flow::Visitor.new(source.ast, helper_index(source)) do |node, frame|
        test(source, node, frame)
      end
    end

    protected def non_production?(source : Source) : Bool
      source.spec? || !ProductionPath.production?(folder_names(source))
    end

    protected def folder_names(source : Source) : Array(String)
      relative_path(source).parts[0...-1]
    end

    protected def relative_path(source : Source) : Path
      Path[source.fullpath].relative_to(Dir.current)
    end

    protected def helper_index(source : Source) : Flow::HelperIndex
      Flow::HelperIndex.empty
    end

    protected def project_helper_index(source : Source, sanitizers : Flow::CallPatternSet, options : Flow::HelperOptions = Flow::HelperOptions.new, &sink : Flow::HelperIndex::Sink) : Flow::HelperIndex
      shared = shared_helpers(sanitizers, options, sink)
      Flow::HelperIndex.new(source.ast, sanitizers, relative_path(source).to_s, shared, options, source.code, &sink)
    end

    protected def project : Flow::Project
      @project || Flow::Project.at
    end

    private def shared_helpers(sanitizers : Flow::CallPatternSet, options : Flow::HelperOptions, sink : Flow::HelperIndex::Sink) : Flow::SharedHelpers
      Flow::SharedHelpers.guarded { @shared_helpers ||= Flow::SharedHelpers.new(project, sanitizers, options, &sink) }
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
