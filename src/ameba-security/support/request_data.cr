module Ameba::Security::Support::RequestData
  HEADER_LOOKUPS = %w[[] []? fetch get get?]

  @[YAML::Field(ignore: true)]
  protected getter request_source : Flow::RequestSource { Flow::RequestSource.new(Flow::CallPatternSet.from_config(extra_sources)) }

  protected def request_sources : Array(Flow::TaintSource)
    [request_source] of Flow::TaintSource
  end
end
