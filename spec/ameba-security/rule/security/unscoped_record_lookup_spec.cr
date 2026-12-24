require "../../../spec_helper"

module Ameba::Rule::Security
  describe UnscopedRecordLookup do
    medium_msg = UnscopedRecordLookup::MSG_MEDIUM
    low_msg = UnscopedRecordLookup::MSG_LOW
    may_msg = UnscopedRecordLookup::MSG_MAY
    high = UnscopedRecordLookup.from_yaml("MinConfidence: High")
    medium = UnscopedRecordLookup.from_yaml("MinConfidence: Medium")
    low = UnscopedRecordLookup.from_yaml("MinConfidence: Low")
    other_methods = UnscopedRecordLookup.from_yaml("MinConfidence: Medium\nLookupMethods: [fetch_record]")
    prefixed = UnscopedRecordLookup.from_yaml("MinConfidence: Low\nCurrentPrefixes: [signed_in_]")
    other_names = UnscopedRecordLookup.from_yaml("MinConfidence: Medium\nAuthorizationNames: [guard]")
    extra_sources = UnscopedRecordLookup.from_yaml("MinConfidence: Medium\nExtraSources: [current_params]")

    describe "high level" do
      it "reports nothing" do
        expect_no_issues high, <<-CRYSTAL
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              draft = DraftQuery.find(draft_id)
              draft.delete
            end
          end
          CRYSTAL
      end
    end

    describe "a route that changes data" do
      it "flags a lookup by a path parameter" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              draft = DraftQuery.find(draft_id)
                    # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              draft.delete
            end
          end
          CRYSTAL
      end

      it "flags a lookup that starts at a model" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          class Items::Update < BrowserAction
            put "/items/:id" do
              item = Item.find!(id)
                   # ^^^^^^^^^^^^^^ error: %{msg}
              item.update
            end
          end
          CRYSTAL
      end

      it "flags a chain with calls that take no argument" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          class Items::Update < BrowserAction
            patch "/items/:item_id" do
              item = ItemQuery.new.preload_owner.find(item_id)
                   # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              item.update
            end
          end
          CRYSTAL
      end

      it "flags a lookup that is not assigned" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              DraftQuery.find(draft_id).delete
            # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a lookup by a query parameter" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          post "/items" do |env|
            item = Item.find(env.params.query["id"])
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            item.touch
          end
          CRYSTAL
      end

      it "follows the id through a local" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          delete "/items/:id" do |env|
            key = env.params.url["id"]
            item = Item.find(key)
                 # ^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a lookup in a method with a route annotation" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          class Drafts
            @[AC::Route::DELETE("/drafts/:id")]
            def remove(id : String)
              draft = Draft.find(id)
                    # ^^^^^^^^^^^^^^ error: %{msg}
              draft.delete
            end
          end
          CRYSTAL
      end

      it "compares the annotation name without regard to case" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          class Drafts
            @[ARTA::Delete("/drafts/:id")]
            def remove(id : String)
              draft = Draft.find(id)
                    # ^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end
    end

    describe "other lookups" do
      it "flags a read-only route at low only" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Drafts::Show < BrowserAction
            get "/drafts/:draft_id" do
              draft = DraftQuery.find(draft_id)
                    # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              render draft
            end
          end
          CRYSTAL
        expect_no_issues medium, <<-CRYSTAL
          class Drafts::Show < BrowserAction
            get "/drafts/:draft_id" do
              draft = DraftQuery.find(draft_id)
              render draft
            end
          end
          CRYSTAL
      end

      it "flags a lookup in a helper method at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              load_draft.delete
            end

            private def load_draft
              DraftQuery.find(draft_id)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a declared parameter in a method at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Items::Touch < BrowserAction
            param item_id : String

            private def load_item
              ItemQuery.find(item_id)
            # ^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a lookup in a method with a read-only annotation at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Drafts
            @[AC::Route::GET("/drafts/:id")]
            def show(id : String)
              Draft.find(id)
            # ^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a lookup with no route around it at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          def load(env)
            Item.find(env.params.query["id"])
          # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags a record that is passed to a policy at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Folders::Delete < BrowserAction
            delete "/folders/:folder_id" do
              folder = FolderQuery.new.preload_user.find(folder_id)
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              FolderPolicy.delete?(folder, current_user)
              folder.delete
            end
          end
          CRYSTAL
      end

      it "flags a lookup that is passed to a policy directly at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Folders::Delete < BrowserAction
            delete "/folders/:folder_id" do
              authorize!(Folder.find(folder_id))
                       # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a record that is passed to a method that authorizes it at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Folders::Delete < BrowserAction
            delete "/folders/:folder_id" do
              folder = Folder.find(folder_id)
                     # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              authorize_folder(folder)
            end
          end
          CRYSTAL
      end

      it "flags a record whose owner is compared with the current user at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Items::Delete < BrowserAction
            delete "/items/:id" do
              item = Item.find(id)
                   # ^^^^^^^^^^^^^ error: %{msg}
              halt 403 unless item.user_id == current_user.id
            end
          end
          CRYSTAL
      end

      it "flags a record whose owner is compared on the other side at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Items::Delete < BrowserAction
            delete "/items/:id" do
              item = Item.find(id)
                   # ^^^^^^^^^^^^^ error: %{msg}
              halt 403 unless current_user.id == item.owner_id
            end
          end
          CRYSTAL
      end

      it "flags a record whose owner is checked with an inequality at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Items::Delete < BrowserAction
            delete "/items/:id" do
              item = Item.find(id)
                   # ^^^^^^^^^^^^^ error: %{msg}
              halt 403 if item.user_id != current_user.id
            end
          end
          CRYSTAL
      end

      it "still flags a record that is passed to a call whose name only holds an authorization name" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          class Items::Delete < BrowserAction
            delete "/items/:id" do
              item = Item.find(id)
                   # ^^^^^^^^^^^^^ error: %{msg}
              cancel(item)
              Scanner.scan(item)
            end
          end
          CRYSTAL
      end

      it "still flags a record that is compared with a value of another origin" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          class Items::Delete < BrowserAction
            delete "/items/:id" do
              item = Item.find(id)
                   # ^^^^^^^^^^^^^ error: %{msg}
              halt 403 unless item.user_id == other_id
            end
          end
          CRYSTAL
      end

      it "still flags a record that is passed to a call with an unrelated name" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          class Items::Delete < BrowserAction
            delete "/items/:id" do
              item = Item.find(id)
                   # ^^^^^^^^^^^^^ error: %{msg}
              Audit.log(item)
            end
          end
          CRYSTAL
      end

      it "still flags when the policy call takes another record" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          class Items::Delete < BrowserAction
            delete "/items/:id" do
              ItemPolicy.update?(current_user, current_user)
              item = Item.find(id)
                   # ^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end
    end

    describe "lookup forms" do
      it "flags find_by with the key as a named argument" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          delete "/items/:id" do |env|
            item = Item.find_by(id: env.params.url["id"])
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags find_by! with a hash" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          delete "/items/:id" do |env|
            item = Item.find_by!({"id" => env.params.url["id"]})
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "flags find with a named tuple" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          delete "/items/:id" do |env|
            item = Item.find({id: env.params.url["id"]})
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not flag find_by on another criterion" do
        expect_no_issues low, <<-CRYSTAL
          post "/login" do |env|
            user = User.find_by(email: env.params.body["email"])
          end
          CRYSTAL
      end

      it "keeps the request origin through a number conversion" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          delete "/items/:id" do |env|
            item = Item.find(env.params.url["id"].to_i64)
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "keeps the request origin through a number read from JSON" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          delete "/items" do |env|
            data = JSON.parse(env.request.body.not_nil!)
            item = Item.find(data["id"].as_i64)
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not flag find?" do
        expect_no_issues low, <<-CRYSTAL
          delete "/items/:id" do |env|
            item = Item.find?(env.params.url["id"])
          end
          CRYSTAL
      end

      it "does not treat a constant in constant case as a record class" do
        expect_no_issues low, <<-CRYSTAL
          delete "/items/:id" do |env|
            item = ITEMS.find(env.params.url["id"])
          end
          CRYSTAL
      end

      it "reports a key that went through a project method one level lower" do
        expect_issue low, <<-CRYSTAL, msg: may_msg
          delete "/items/:id" do |env|
            item = Item.find(normalize(env.params.url["id"]))
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
        expect_no_issues medium, <<-CRYSTAL
          delete "/items/:id" do |env|
            item = Item.find(normalize(env.params.url["id"]))
          end
          CRYSTAL
      end

      it "does not follow a request key into a table" do
        expect_no_issues low, <<-CRYSTAL
          delete "/items/:id" do |env|
            item = Item.find(IDS[env.params.url["id"]])
          end
          CRYSTAL
      end
    end

    describe "scoping" do
      it "does not count a call with only literal arguments" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          delete "/items/:id" do |env|
            item = Item.limit(1).preload(:owner).find(env.params.url["id"])
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "does not count an argument that is not a value of the current user" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          delete "/items/:id" do |env|
            item = Item.where(shelf_id: shelf.id).find(env.params.url["id"])
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
          end
          CRYSTAL
      end

      it "counts a local variable named for the current user" do
        expect_no_issues low, <<-CRYSTAL
          delete "/items/:id" do |env|
            current_owner = load_owner(env)
            item = Item.where(owner_id: current_owner.id).find(env.params.url["id"])
          end
          CRYSTAL
      end

      it "counts an instance variable named for the current user" do
        expect_no_issues low, <<-CRYSTAL
          delete "/items/:id" do |env|
            item = Item.where(owner: @current_owner).find(env.params.url["id"])
          end
          CRYSTAL
      end

      it "recognises an owner comparison with a local variable" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          delete "/items/:id" do |env|
            current_owner = load_owner(env)
            item = Item.find(env.params.url["id"])
                 # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            halt 403 unless item.owner_id == current_owner.id
          end
          CRYSTAL
        expect_no_issues low, <<-CRYSTAL, path: "src/items_spec.cr"
          item = Item.find(env.params.url["id"])
          CRYSTAL
      end

      it "honours configured current prefixes" do
        expect_no_issues prefixed, <<-CRYSTAL
          delete "/items/:id" do |env|
            item = Item.where(owner: signed_in_owner).find(env.params.url["id"])
          end
          CRYSTAL
      end
    end

    describe "route annotations" do
      it "matches the documented annotation names only" do
        expect_no_issues medium, <<-CRYSTAL
          class Items
            @[Other::Delete("/items/:id")]
            def remove(id : String)
              Item.find(id)
            end
          end
          CRYSTAL
      end
    end

    describe "exclusions" do
      it "ignores a chain scoped by a call with an argument" do
        expect_no_issues low, <<-CRYSTAL
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              draft = DraftQuery.new.user_id(current_user.id).find(draft_id)
              draft.delete
            end
          end
          CRYSTAL
      end

      it "ignores a chain scoped by a call with a block" do
        expect_no_issues low, <<-CRYSTAL
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              draft = DraftQuery.new.where { |q| q.user_id(current_user.id) }.find(draft_id)
              draft.delete
            end
          end
          CRYSTAL
      end

      it "ignores a chain scoped by a named argument" do
        expect_no_issues low, <<-CRYSTAL
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              draft = DraftQuery.new.owned(by: current_user).find(draft_id)
              draft.delete
            end
          end
          CRYSTAL
      end

      it "ignores a chain that starts at a value" do
        expect_no_issues low, <<-CRYSTAL
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              draft = current_user.drafts.find(draft_id)
              draft.delete
            end
          end
          CRYSTAL
      end

      it "ignores a lookup without receiver" do
        expect_no_issues low, <<-CRYSTAL
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              find(draft_id)
            end
          end
          CRYSTAL
      end

      it "ignores an id that does not come from the request" do
        expect_no_issues low, <<-CRYSTAL
          class Drafts::Delete < BrowserAction
            delete "/drafts" do
              draft = DraftQuery.find(current_user.draft_id)
              draft.delete
            end
          end
          CRYSTAL
      end

      it "ignores a lookup method that is not configured" do
        expect_no_issues low, <<-CRYSTAL
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              DraftQuery.find_each(draft_id)
            end
          end
          CRYSTAL
      end

      it "ignores a lookup in a spec file" do
        expect_no_issues medium, <<-CRYSTAL, path: "src/drafts_spec.cr"
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              DraftQuery.find(draft_id)
            end
          end
          CRYSTAL
      end

      it "ignores a lookup in a macro" do
        expect_no_issues low, <<-CRYSTAL
          macro lookup
            delete "/drafts/:draft_id" do
              DraftQuery.find(draft_id)
            end
          end
          CRYSTAL
      end
    end

    describe "properties" do
      it "uses configured lookup methods" do
        expect_issue other_methods, <<-CRYSTAL, msg: medium_msg
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              DraftQuery.fetch_record(draft_id)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
        expect_no_issues other_methods, <<-CRYSTAL
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              DraftQuery.find(draft_id)
            end
          end
          CRYSTAL
      end

      it "uses configured authorization names" do
        expect_issue other_names, <<-CRYSTAL, msg: medium_msg
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              draft = DraftQuery.find(draft_id)
                    # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              Policy.allowed?(draft)
            end
          end
          CRYSTAL
        expect_no_issues other_names, <<-CRYSTAL
          class Drafts::Delete < BrowserAction
            delete "/drafts/:draft_id" do
              draft = DraftQuery.find(draft_id)
              guard_draft(draft)
            end
          end
          CRYSTAL
      end

      it "uses configured extra sources" do
        expect_issue extra_sources, <<-CRYSTAL, msg: medium_msg
          class Drafts::Delete < BrowserAction
            delete "/drafts" do
              DraftQuery.find(current_params)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end
    end

    describe "request data that the project declares as a number" do
      it "flags a lookup by the member" do
        rule = with_project(UnscopedRecordLookup.from_yaml("MinConfidence: Medium"), {"src/settings.cr" => "class Settings\n  property draft_id : Int64\nend"})
        expect_issue rule, <<-CRYSTAL, msg: medium_msg
          class Drafts::Delete < BrowserAction
            delete "/drafts" do
              DraftQuery.find(params.draft_id)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end
    end
  end
end
