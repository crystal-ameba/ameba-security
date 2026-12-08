module Ameba::Security::Support::RequestData
  @[YAML::Field(ignore: true)]
  @request_source : Flow::RequestSource?

  protected def request_source : Flow::RequestSource
    @request_source ||= Flow::RequestSource.new(Flow::CallPatternSet.from_config(extra_sources))
  end
end
