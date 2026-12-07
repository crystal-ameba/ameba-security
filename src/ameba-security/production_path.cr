module Ameba::Security::ProductionPath
  NON_PRODUCTION_FOLDERS = %w[spec test tests e2e examples example samples sample bench benchmark benchmarks]
  SOURCE_FOLDER          = "src"

  def self.production?(folders : Array(String)) : Bool
    folder = folders.find { |name| name == SOURCE_FOLDER || name.in?(NON_PRODUCTION_FOLDERS) }
    folder.nil? || folder == SOURCE_FOLDER
  end
end
