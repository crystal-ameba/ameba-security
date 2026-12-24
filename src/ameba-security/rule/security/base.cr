module Ameba::Rule::Security
  abstract class Base < Ameba::Rule::Base
    alias Flow = Ameba::Security::Flow
    alias Confidence = Ameba::Security::Confidence
    alias Support = Ameba::Security::Support
    alias ProductionPath = Ameba::Security::ProductionPath

    DEFAULT_MIN_CONFIDENCE = Confidence::High
    DOCUMENTATION_URL      = "https://github.com/crystal-ameba/ameba-security/blob/main/src/ameba-security/rule/security/%s.cr"

    macro inherited
      @[YAML::Field(key: "MinConfidence")]
      property min_confidence : Ameba::Security::Confidence = DEFAULT_MIN_CONFIDENCE

      macro finished
        def self.documentation_url : String
          DOCUMENTATION_URL % {{ @type.name.split("::").last.underscore }}
        end
      end
    end

    @[YAML::Field(ignore: true)]
    @project : Flow::Project?

    SHARED_PROJECT = Flow::SharedProject.new

    @[YAML::Field(ignore: true)]
    @disk_project : Flow::Project?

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
      @shared_helpers = nil
    end

    def test(source : Source, node : Crystal::ASTNode, frame : Flow::Frame)
    end

    protected def examine(source : Source) : Nil
      Flow::Visitor.new(source.ast, helper_index(source), declarations(source)) do |node, frame|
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
      return project_path(source) if project_path_usable?(source)

      source.fullpath.relative_to(default_project_root)
    end

    protected def project_root(source : Source) : String
      return default_project_root.to_s unless project_path_usable?(source)

      relative_path(source).parts.reduce(source.fullpath) { |path, _| path.parent }.to_s
    end

    protected def helper_index(source : Source) : Flow::HelperIndex
      Flow::HelperIndex.empty
    end

    protected def declarations(source : Source) : Flow::Declarations
      Flow::Declarations.new(source.ast, relative_path(source).to_s, source.code) { project(source) }
    end

    protected def project_helper_index(source : Source, sanitizers : Flow::CallPatternSet, options : Flow::HelperOptions = Flow::HelperOptions.new, &sink : Flow::HelperIndex::Sink) : Flow::HelperIndex
      shared = shared_helpers(source, sanitizers, options, sink)
      Flow::HelperIndex.new(source.ast, sanitizers, relative_path(source).to_s, shared, options, source.code, &sink)
    end

    private def project_path(source : Source) : Path
      source.project_path.normalize
    end

    private def project_path_usable?(source : Source) : Bool
      relative = project_path(source)
      return false if relative.absolute?

      source.fullpath.parts.last(relative.parts.size) == relative.parts
    end

    private def default_project_root : Path
      Path[Dir.current]
    end

    private def shared_helpers(source : Source, sanitizers : Flow::CallPatternSet, options : Flow::HelperOptions, sink : Flow::HelperIndex::Sink) : Flow::SharedHelpers
      project = project(source)
      helpers = @shared_helpers
      return helpers if helpers && helpers.project.same?(project)

      @shared_helpers = Flow::SharedHelpers.new(project, sanitizers, options, &sink)
    end

    private def project(source : Source) : Flow::Project
      given = @project
      return given if given

      root = project_root(source)
      project = @disk_project
      return project if project && project.root == root

      @disk_project = SHARED_PROJECT.for(root, name)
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
