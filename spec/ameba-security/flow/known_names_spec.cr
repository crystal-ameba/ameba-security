require "../../spec_helper"

module Ameba::Security::Flow
  describe KnownNames do
    it "knows names of standard library methods" do
      %w[delete read open run find each_with_index empty? sort! size=].each do |name|
        KnownNames.stdlib?(name).should be_true
      end
    end

    it "does not know names that the standard library lacks" do
      %w[remove_attachment delete_image purge_cache_entry].each do |name|
        KnownNames.stdlib?(name).should be_false
      end
    end

    it "keeps the trailing mark of a name" do
      KnownNames.stdlib?("size?").should be_false
    end
  end

  describe DefNames do
    it "reads instance and class method names" do
      text = <<-CRYSTAL
        def one
        end
          def self.two?(x)
          end
        private def three!
        end
        abstract def four=(value)
        # def commented
        CRYSTAL
      DefNames.in(text).should eq %w[one two? three! four=]
    end

    it "skips operators" do
      DefNames.in("def ==(other)\nend").should be_empty
    end
  end
end
