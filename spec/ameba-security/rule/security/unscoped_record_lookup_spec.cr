require "../../../spec_helper"

module Ameba::Rule::Security
  describe UnscopedRecordLookup do
    medium_msg = UnscopedRecordLookup::MEDIUM_MSG
    low_msg = UnscopedRecordLookup::LOW_MSG
    subject = UnscopedRecordLookup.new
    medium = UnscopedRecordLookup.from_yaml("MinConfidence: Medium")
    low = UnscopedRecordLookup.from_yaml("MinConfidence: Low")
    other_methods = UnscopedRecordLookup.from_yaml("MinConfidence: Medium\nLookupMethods: [find_by]")
    other_names = UnscopedRecordLookup.from_yaml("MinConfidence: Medium\nAuthorizationNames: [guard]")
    extra_sources = UnscopedRecordLookup.from_yaml("MinConfidence: Medium\nExtraSources: [current_params]")

    describe "default level" do
      it "reports nothing" do
        expect_no_issues subject, <<-CRYSTAL
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              token = TokenQuery.find(token_id)
              token.delete
            end
          end
          CRYSTAL
      end
    end

    describe "a route that changes data" do
      it "flags a lookup by a path parameter" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              token = TokenQuery.find(token_id)
                    # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              token.delete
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
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              TokenQuery.find(token_id).delete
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
          class Tokens
            @[Route::DELETE("/tokens/:id")]
            def remove(id : String)
              token = Token.find(id)
                    # ^^^^^^^^^^^^^^ error: %{msg}
              token.delete
            end
          end
          CRYSTAL
      end

      it "compares the annotation name without regard to case" do
        expect_issue medium, <<-CRYSTAL, msg: medium_msg
          class Tokens
            @[Web::Delete("/tokens/:id")]
            def remove(id : String)
              token = Token.find(id)
                    # ^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end
    end

    describe "other lookups" do
      it "flags a read-only route at low only" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Tokens::Show < BrowserAction
            get "/tokens/:token_id" do
              token = TokenQuery.find(token_id)
                    # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              render token
            end
          end
          CRYSTAL
        expect_no_issues medium, <<-CRYSTAL
          class Tokens::Show < BrowserAction
            get "/tokens/:token_id" do
              token = TokenQuery.find(token_id)
              render token
            end
          end
          CRYSTAL
      end

      it "flags a lookup in a helper method at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              load_token.delete
            end

            private def load_token
              TokenQuery.find(token_id)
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
          class Tokens
            @[Route::GET("/tokens/:id")]
            def show(id : String)
              Token.find(id)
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
          class Domains::Delete < BrowserAction
            delete "/domains/:domain_id" do
              domain = DomainQuery.new.preload_user.find(domain_id)
                     # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              DomainPolicy.delete?(domain, current_user)
              domain.delete
            end
          end
          CRYSTAL
      end

      it "flags a lookup that is passed to a policy directly at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Domains::Delete < BrowserAction
            delete "/domains/:domain_id" do
              authorize!(Domain.find(domain_id))
                       # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end

      it "flags a record that is passed to a method that authorizes it at low" do
        expect_issue low, <<-CRYSTAL, msg: low_msg
          class Domains::Delete < BrowserAction
            delete "/domains/:domain_id" do
              domain = Domain.find(domain_id)
                     # ^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              authorize_domain(domain)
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

    describe "exclusions" do
      it "ignores a chain scoped by a call with an argument" do
        expect_no_issues low, <<-CRYSTAL
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              token = TokenQuery.new.user_id(current_user.id).find(token_id)
              token.delete
            end
          end
          CRYSTAL
      end

      it "ignores a chain scoped by a call with a block" do
        expect_no_issues low, <<-CRYSTAL
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              token = TokenQuery.new.where { |q| q.user_id(current_user.id) }.find(token_id)
              token.delete
            end
          end
          CRYSTAL
      end

      it "ignores a chain scoped by a named argument" do
        expect_no_issues low, <<-CRYSTAL
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              token = TokenQuery.new.owned(by: current_user).find(token_id)
              token.delete
            end
          end
          CRYSTAL
      end

      it "ignores a chain that starts at a value" do
        expect_no_issues low, <<-CRYSTAL
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              token = current_user.tokens.find(token_id)
              token.delete
            end
          end
          CRYSTAL
      end

      it "ignores a lookup without receiver" do
        expect_no_issues low, <<-CRYSTAL
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              find(token_id)
            end
          end
          CRYSTAL
      end

      it "ignores an id that does not come from the request" do
        expect_no_issues low, <<-CRYSTAL
          class Tokens::Delete < BrowserAction
            delete "/tokens" do
              token = TokenQuery.find(current_user.token_id)
              token.delete
            end
          end
          CRYSTAL
      end

      it "ignores a lookup method that is not configured" do
        expect_no_issues low, <<-CRYSTAL
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              TokenQuery.find_by(token_id)
            end
          end
          CRYSTAL
      end

      it "ignores a lookup in a spec file" do
        expect_no_issues medium, <<-CRYSTAL, path: "src/tokens_spec.cr"
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              TokenQuery.find(token_id)
            end
          end
          CRYSTAL
      end

      it "ignores a lookup in a macro" do
        expect_no_issues low, <<-CRYSTAL
          macro lookup
            delete "/tokens/:token_id" do
              TokenQuery.find(token_id)
            end
          end
          CRYSTAL
      end
    end

    describe "properties" do
      it "uses configured lookup methods" do
        expect_issue other_methods, <<-CRYSTAL, msg: medium_msg
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              TokenQuery.find_by(token_id)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
        expect_no_issues other_methods, <<-CRYSTAL
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              TokenQuery.find(token_id)
            end
          end
          CRYSTAL
      end

      it "uses configured authorization names" do
        expect_issue other_names, <<-CRYSTAL, msg: medium_msg
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              token = TokenQuery.find(token_id)
                    # ^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
              Policy.allowed?(token)
            end
          end
          CRYSTAL
        expect_no_issues other_names, <<-CRYSTAL
          class Tokens::Delete < BrowserAction
            delete "/tokens/:token_id" do
              token = TokenQuery.find(token_id)
              guard_token(token)
            end
          end
          CRYSTAL
      end

      it "uses configured extra sources" do
        expect_issue extra_sources, <<-CRYSTAL, msg: medium_msg
          class Tokens::Delete < BrowserAction
            delete "/tokens" do
              TokenQuery.find(current_params)
            # ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ error: %{msg}
            end
          end
          CRYSTAL
      end
    end
  end
end
