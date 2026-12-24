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

    it "knows the members of the values that a request holds" do
      %w[body headers resource query_params filename content_type path name expires size to_s host strip].each do |name|
        KnownNames.request_value_member?(name).should be_true
      end
    end

    it "knows the members of a CSV row and an XML node" do
      %w[row to_h children content text attributes inner_text root].each do |name|
        KnownNames.request_value_member?(name).should be_true
      end
    end

    it "does not count the members of a server or a socket" do
      KnownNames.stdlib?("listen").should be_true
      KnownNames.request_value_member?("listen").should be_false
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

    it "reads the names of accessors and record fields" do
      text = <<-CRYSTAL
        getter one : String, two = 1
        private class_property :three
        getter! four : Int32
          property("five")
        getter six : Int32,
          seven : String
        record Pair, eight : Int32, nine = 1
        setter ten : String
        # getter commented : String
        CRYSTAL
      DefNames.of_accessors(text).should eq %w[one two three four four? five six seven Pair eight nine]
    end
  end
end
