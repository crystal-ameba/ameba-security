module Ameba::Security::ProductionPath
  NON_PRODUCTION_FOLDERS = %w[spec test tests e2e examples example samples sample bench benchmark benchmarks]
  SOURCE_FOLDER          = "src"
  NON_PRODUCTION_NAME    = Regex.union(NON_PRODUCTION_FOLDERS)

  # False when no folder of the path can have one of the names, which most paths show without being split.
  def self.mentions_non_production?(path : String) : Bool
    path.matches?(NON_PRODUCTION_NAME)
  rescue ArgumentError
    true
  end

  def self.production?(folders : Array(String)) : Bool
    folder = folders.find { |name| name == SOURCE_FOLDER || name.in?(NON_PRODUCTION_FOLDERS) }
    folder.nil? || folder == SOURCE_FOLDER
  end
end
