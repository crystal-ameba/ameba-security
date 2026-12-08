module Ameba::Security::Support::RequestData
  @[YAML::Field(ignore: true)]
  protected getter request_source : Flow::RequestSource do
    Flow::RequestSource.new(Flow::CallPatternSet.from_config(extra_sources))
  end

  protected def request_sources : Array(Flow::TaintSource)
    [request_source] of Flow::TaintSource
  end
end
