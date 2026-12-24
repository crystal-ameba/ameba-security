module Ameba::Security::Flow
  # Gives all rules of one run the same project. A run holds each rule once, so a rule that asks again belongs
  # to a new run, and the files may have changed since.
  class SharedProject
    @project : Project?
    @rules = Set(String).new
    @lock = Mutex.new

    def for(root : String, rule : String) : Project
      @lock.synchronize do
        project = @project
        return project if project && project.root == root && @rules.add?(rule)

        @rules = Set{rule}
        @project = Project.new(root, DiskFiles.new(root))
      end
    end
  end
end
