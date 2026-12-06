#include <algorithm>
#include <catch2/catch_test_macros.hpp>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "json.hpp"

#include "../TestHelpers.h"
#include "VaultClient.h"

// The identity secrets engine, and JWT auth fed with Vault's own identity
// tokens, so that the whole sign-and-verify path runs without an outside
// identity provider.

using TestHelpers::parse;
using TestHelpers::TestAuthMount;

namespace {
std::vector<std::string> keys(const std::optional<std::string> &response) {
  return parse(response)["data"]["keys"];
}

// A userpass user. Logging in gives a token that, unlike the root token,
// belongs to an entity.
class TestUser {
public:
  explicit TestUser(const Vault::Client &client)
      : mount_(client, "libvault-identity-users", "userpass"),
        userPass_(client, mount_.path()) {
    REQUIRE(userPass_.createUser(
        Vault::Path{"user"},
        {{"password", "secret"}, {"token_policies", "libvault-identity"}}));
    auto login =
        parse(userPass_.login(Vault::Path{"user"}, {{"password", "secret"}}));
    token_ = login["auth"]["client_token"];
    entityId_ = login["auth"]["entity_id"];
  }

  [[nodiscard]] const std::string &token() const { return token_; }
  [[nodiscard]] const std::string &entityId() const { return entityId_; }

private:
  TestAuthMount mount_;
  Vault::UserPass userPass_;
  std::string token_;
  std::string entityId_;
};

// Lets a user's token sign identity tokens and manage its own TOTP secret.
void allowIdentity(const Vault::Client &client) {
  REQUIRE(Vault::Sys::Policy(client).create(
      Vault::Path{"libvault-identity"},
      {{"policy", R"(path "identity/oidc/token/*" { capabilities = ["read"] }
path "identity/mfa/method/totp/generate" { capabilities = ["update"] })"}}));
}
} // namespace

TEST_CASE("Identity tokens log in through JWT auth") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  allowIdentity(vaultClient);
  TestUser user(vaultClient);
  Vault::Identity::IdentityTokens tokens(vaultClient);
  const Vault::Path key{"libvault-key"};
  const Vault::Path role{"libvault-role"};

  REQUIRE(parse(tokens.readConfigurations())["data"].contains("issuer"));
  REQUIRE(tokens.configure({{"issuer", ""}}));

  REQUIRE(tokens.createNamedKey(
      key, {{"allowed_client_ids", "*"}, {"algorithm", "RS256"}}));
  REQUIRE(parse(tokens.readNamedKey(key))["data"]["algorithm"] == "RS256");
  REQUIRE(keys(tokens.listNamedKeys()).size() >= 1);
  REQUIRE(tokens.rotateNamedKey(key, {{"verification_ttl", "1h"}}));

  REQUIRE(tokens.createRole(role, {{"key", key.value()}, {"ttl", "5m"}}));
  REQUIRE(tokens.updateRole(role, {{"key", key.value()}, {"ttl", "10m"}}));
  auto roleData = parse(tokens.readRole(role))["data"];
  REQUIRE(roleData["ttl"] == 600);
  const std::string clientId = roleData["client_id"];
  REQUIRE(keys(tokens.listRoles()).size() >= 1);

  // Only a token with an entity can be issued an identity token.
  Vault::Client userClient = TestHelpers::Token::login(user.token());
  const std::string jwt =
      parse(Vault::Identity::IdentityTokens(userClient)
                .generateSignedIdToken(role))["data"]["token"];
  REQUIRE(parse(tokens.introspectSignedIdToken({{"token", jwt}}))["active"] ==
          true);
  REQUIRE(parse(tokens.readWellKnownConfigurations()).contains("jwks_uri"));
  REQUIRE(parse(tokens.readActivePublicKeys())["keys"].size() >= 1);

  SECTION("JWT auth verifies the token against Vault's own keys") {
    TestAuthMount mount(vaultClient, "libvault-jwt", "jwt");
    Vault::JwtOidc jwtAuth(vaultClient, mount.path());
    const Vault::Path jwtRole{"libvault"};

    // Vault reaches itself at this address inside its container.
    REQUIRE(jwtAuth.configure(
        {{"jwks_url",
          "http://127.0.0.1:8200/v1/identity/oidc/.well-known/keys"}}));
    REQUIRE(parse(jwtAuth.readConfig())["data"]["jwks_url"] ==
            "http://127.0.0.1:8200/v1/identity/oidc/.well-known/keys");
    REQUIRE(jwtAuth.createRole(
        jwtRole, {{"role_type", "jwt"},
                  {"user_claim", "sub"},
                  {"bound_audiences", std::vector<std::string>{clientId}}}));
    REQUIRE(jwtAuth.updateRole(
        jwtRole, {{"role_type", "jwt"},
                  {"user_claim", "sub"},
                  {"bound_audiences", std::vector<std::string>{clientId}},
                  {"token_ttl", "5m"}}));
    REQUIRE(parse(jwtAuth.readRole(jwtRole))["data"]["token_ttl"] == 300);
    REQUIRE(keys(jwtAuth.listRoles()) == std::vector<std::string>{"libvault"});

    auto login = parse(jwtAuth.jwtLogin({{"role", "libvault"}, {"jwt", jwt}}));
    REQUIRE_FALSE(login["auth"]["client_token"].get<std::string>().empty());

    Vault::JwtStrategy strategy(Vault::RoleId{"libvault"}, Vault::Jwt{jwt},
                                mount.path());
    Vault::Config config = Vault::ConfigBuilder()
                               .withTlsEnabled(false)
                               .withHost(Vault::Host{"localhost"})
                               .build();
    Vault::Client jwtClient(config, strategy);
    REQUIRE(jwtClient.is_authenticated());

    REQUIRE(jwtAuth.deleteRole(jwtRole));
  }

  REQUIRE(tokens.deleteRole(role));
  REQUIRE(tokens.deleteNamedKey(key));
}

TEST_CASE("Identity entities and groups by name and ID") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Identity::Entity entities(vaultClient);
  Vault::Identity::Group groups(vaultClient);
  const Vault::Path first{"libvault-first"};
  const Vault::Path second{"libvault-second"};

  SECTION("entities") {
    REQUIRE(entities.createByName(first, {{"policies", "default"}}));
    REQUIRE(entities.updateByName(first, {{"policies", "admin"}}));
    auto entity = parse(entities.readByName(first))["data"];
    REQUIRE(entity["policies"][0] == "admin");
    const Vault::Path id{entity["id"].get<std::string>()};
    REQUIRE(entities.updateById(id, {{"metadata", Vault::Map{{"a", "b"}}}}));
    REQUIRE(parse(entities.readById(id))["data"]["metadata"]["a"] == "b");
    REQUIRE(keys(entities.listByName()).size() >= 1);
    REQUIRE(keys(entities.listById()).size() >= 1);

    auto lookup = parse(Vault::Identity::Lookup(vaultClient)
                            .lookupEntity({{"name", first.value()}}));
    REQUIRE(lookup["data"]["id"] == id.value());

    // Merging moves the second entity into the first.
    const std::string secondId =
        parse(entities.createByName(second, {}))["data"]["id"];
    REQUIRE(entities.merge(
        {{"to_entity_id", id.value()},
         {"from_entity_ids", std::vector<std::string>{secondId}}}));
    REQUIRE_FALSE(entities.readById(Vault::Path{secondId}));

    REQUIRE(entities.batchDeleteById(
        {{"entity_ids", std::vector<std::string>{id.value()}}}));
    REQUIRE_FALSE(entities.readById(id));

    REQUIRE(entities.createByName(second, {}));
    REQUIRE(entities.deleteByName(second));
    REQUIRE_FALSE(entities.readByName(second));
  }

  SECTION("groups") {
    REQUIRE(groups.createByName(first, {{"policies", "default"}}));
    REQUIRE(groups.updateByName(first, {{"policies", "admin"}}));
    auto group = parse(groups.readByName(first))["data"];
    REQUIRE(group["policies"][0] == "admin");
    const Vault::Path id{group["id"].get<std::string>()};
    REQUIRE(groups.updateById(id, {{"metadata", Vault::Map{{"a", "b"}}}}));
    REQUIRE(parse(groups.readById(id))["data"]["metadata"]["a"] == "b");
    REQUIRE(keys(groups.listByName()).size() >= 1);
    REQUIRE(keys(groups.listById()).size() >= 1);

    auto lookup = parse(Vault::Identity::Lookup(vaultClient)
                            .lookupGroup({{"name", first.value()}}));
    REQUIRE(lookup["data"]["id"] == id.value());

    REQUIRE(groups.deleteById(id));
    REQUIRE_FALSE(groups.readById(id));
    REQUIRE(groups.createByName(second, {}));
    REQUIRE(groups.deleteByName(second));
  }
}

TEST_CASE("Identity aliases by ID") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  auto auth = parse(Vault::Sys::Auth(vaultClient).list());
  const std::string accessor = auth["data"]["token/"]["accessor"];

  SECTION("entity alias") {
    Vault::Identity::Entity entities(vaultClient);
    Vault::Identity::EntityAlias aliases(vaultClient);
    const std::string entityId = parse(entities.createByName(
        Vault::Path{"libvault-alias-entity"}, {}))["data"]["id"];
    const Vault::Path id{
        parse(aliases.create({{"name", "libvault-alias"},
                              {"canonical_id", entityId},
                              {"mount_accessor", accessor}}))["data"]["id"]
            .get<std::string>()};
    REQUIRE(aliases.updateById(id, {{"name", "libvault-renamed"},
                                    {"canonical_id", entityId},
                                    {"mount_accessor", accessor}}));
    REQUIRE(parse(aliases.readById(id))["data"]["name"] == "libvault-renamed");
    REQUIRE(keys(aliases.listById()).size() >= 1);
    REQUIRE(aliases.deleteById(id));
    REQUIRE(entities.deleteById(Vault::Path{entityId}));
  }

  SECTION("group alias") {
    Vault::Identity::Group groups(vaultClient);
    Vault::Identity::GroupAlias aliases(vaultClient);
    const std::string groupId =
        parse(groups.createByName(Vault::Path{"libvault-alias-group"},
                                  {{"type", "external"}}))["data"]["id"];
    const Vault::Path id{
        parse(aliases.create({{"name", "libvault-alias"},
                              {"canonical_id", groupId},
                              {"mount_accessor", accessor}}))["data"]["id"]
            .get<std::string>()};
    REQUIRE(aliases.updateById(id, {{"name", "libvault-renamed"},
                                    {"canonical_id", groupId},
                                    {"mount_accessor", accessor}}));
    REQUIRE(parse(aliases.readById(id))["data"]["name"] == "libvault-renamed");
    REQUIRE(keys(aliases.listById()).size() >= 1);
    REQUIRE(aliases.deleteById(id));
    REQUIRE(groups.deleteById(Vault::Path{groupId}));
  }
}

TEST_CASE("Identity OIDC provider clients, assignments and updates") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Identity::OidcProvider oidc(vaultClient);
  Vault::Identity::IdentityTokens tokens(vaultClient);
  const Vault::Path key{"libvault-provider-key"};
  const Vault::Path scope{"libvault-scope"};
  const Vault::Path assignment{"libvault-assignment"};
  const Vault::Path client{"libvault-client"};
  const Vault::Path provider{"libvault-provider"};

  REQUIRE(tokens.createNamedKey(key, {{"allowed_client_ids", "*"}}));

  REQUIRE(oidc.createScope(scope, {{"template", R"({"a": "b"})"}}));
  REQUIRE(oidc.updateScope(
      scope, {{"template", R"({"c": "d"})"}, {"description", "updated"}}));
  REQUIRE(parse(oidc.readScope(scope))["data"]["description"] == "updated");
  REQUIRE(keys(oidc.listScopes()).size() >= 1);

  REQUIRE(oidc.createAssignment(
      assignment, {{"entity_ids", std::vector<std::string>{"*"}}}));
  REQUIRE(oidc.updateAssignment(
      assignment, {{"group_ids", std::vector<std::string>{"*"}}}));
  REQUIRE(parse(oidc.readAssignment(assignment))["data"]["group_ids"][0] ==
          "*");
  REQUIRE(keys(oidc.listAssignments()).size() >= 1);

  REQUIRE(oidc.createClient(
      client, {{"key", key.value()},
               {"redirect_uris",
                std::vector<std::string>{"https://libvault.test/callback"}},
               {"assignments", std::vector<std::string>{assignment.value()}}}));
  REQUIRE(oidc.updateClient(client, {{"id_token_ttl", "10m"}}));
  auto clientData = parse(oidc.readClient(client))["data"];
  REQUIRE(clientData["id_token_ttl"] == 600);
  REQUIRE(keys(oidc.listClients()).size() >= 1);

  REQUIRE(oidc.createProvider(
      provider,
      {{"allowed_client_ids",
        std::vector<std::string>{clientData["client_id"].get<std::string>()}},
       {"scopes_supported", std::vector<std::string>{scope.value()}}}));
  REQUIRE(oidc.updateProvider(provider, {{"issuer", "http://127.0.0.1:8200"}}));
  REQUIRE(parse(oidc.readProvider(provider))["data"]["issuer"]
              .get<std::string>()
              .rfind("http://127.0.0.1:8200", 0) == 0);
  // The filter also matches Vault's default provider, which allows any client.
  auto providers = keys(oidc.listProviders(
      {{"allowed_client_id", clientData["client_id"].get<std::string>()}}));
  REQUIRE(std::find(providers.begin(), providers.end(), "libvault-provider") !=
          providers.end());

  REQUIRE(oidc.deleteProvider(provider));
  REQUIRE(oidc.deleteClient(client));
  REQUIRE(oidc.deleteAssignment(assignment));
  REQUIRE(oidc.deleteScope(scope));
  REQUIRE(tokens.deleteNamedKey(key));
}

TEST_CASE("Identity MFA updates and TOTP secrets") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  allowIdentity(vaultClient);
  TestUser user(vaultClient);
  Vault::Identity::Mfa mfa(vaultClient);
  const Vault::Path type{"totp"};
  const Vault::Path enforcement{"libvault-update"};

  const Vault::Path id{parse(mfa.createMethod(
      type, {{"issuer", "libvault"}}))["data"]["method_id"]
                           .get<std::string>()};
  REQUIRE(mfa.updateMethod(type, id, {{"issuer", "libvault"}, {"period", 60}}));
  REQUIRE(parse(mfa.readMethod(type, id))["data"]["period"] == 60);
  REQUIRE(keys(mfa.listMethods()).size() >= 1);

  REQUIRE(mfa.createLoginEnforcement(
      enforcement,
      {{"mfa_method_ids", std::vector<std::string>{id.value()}},
       {"auth_method_types", std::vector<std::string>{"approle"}}}));
  REQUIRE(mfa.updateLoginEnforcement(
      enforcement,
      {{"mfa_method_ids", std::vector<std::string>{id.value()}},
       {"auth_method_types", std::vector<std::string>{"userpass"}}}));
  REQUIRE(parse(mfa.readLoginEnforcement(
              enforcement))["data"]["auth_method_types"][0] == "userpass");
  REQUIRE(keys(mfa.listLoginEnforcements()).size() >= 1);
  REQUIRE(mfa.deleteLoginEnforcement(enforcement));

  // A user generates their own secret; an admin can replace or destroy it.
  Vault::Client userClient = TestHelpers::Token::login(user.token());
  REQUIRE(parse(Vault::Identity::Mfa(userClient)
                    .generateTotp({{"method_id", id.value()}}))["data"]
              .contains("url"));
  REQUIRE(mfa.adminDestroyTotp(
      {{"method_id", id.value()}, {"entity_id", user.entityId()}}));
  REQUIRE(parse(mfa.adminGenerateTotp(
      {{"method_id", id.value()}, {"entity_id", user.entityId()}}))["data"]
              .contains("url"));
  REQUIRE(mfa.adminDestroyTotp(
      {{"method_id", id.value()}, {"entity_id", user.entityId()}}));

  REQUIRE(mfa.deleteMethod(type, id));
}
