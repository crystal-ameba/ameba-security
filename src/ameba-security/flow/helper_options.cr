module Ameba::Security::Flow
  record HelperOptions, scalar_parameters : Bool = true, excluded_folders : Array(String) = Array(String).new, hint : Regex? = nil, node_test : Proc(Crystal::ASTNode, Bool)? = nil do
    def excluded?(path : String) : Bool
      Path[path].parts[0...-1].any?(&.in?(excluded_folders))
    end

    def trackable?(arg : Crystal::Arg) : Bool
      !arg.name.empty? && (scalar_parameters || !RequestTypes.scalar?(arg.restriction))
    end

    def candidate_in?(ast : Crystal::ASTNode) : Bool
      test = node_test
      test.nil? || NodeFinder.found_in?(ast, &test)
    rescue ArgumentError | Regex::Error
      true
    end

    def hint_matches?(text : String) : Bool
      pattern = hint
      pattern.nil? || pattern.matches?(text)
    rescue ArgumentError | Regex::Error
      true
    end
  end
end
