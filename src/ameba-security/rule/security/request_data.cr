module Ameba::Rule::Security::RequestData
  alias Flow = Ameba::Security::Flow

  @[YAML::Field(ignore: true)]
  @request_source : Flow::RequestSource?

  abstract def extra_sources : Array(String)

  protected def request_source : Flow::RequestSource
    @request_source ||= Flow::RequestSource.new(Flow::CallPatternSet.from_config(extra_sources))
  end
end
