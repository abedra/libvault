#include <catch2/catch_test_macros.hpp>
#include <optional>
#include <string>

#include "json.hpp"

#include "TestHelpers.h"
#include "VaultClient.h"

// Auth method endpoints the open-source dev server supports without an
// external identity provider. Each test enables its auth method at a path of
// its own, which also exercises the custom mount constructors, and disables
// it afterwards.

namespace {
nlohmann::json parse(const std::optional<std::string> &response) {
  REQUIRE(response);
  return nlohmann::json::parse(response.value());
}

// Enables an auth method for the life of a test.
class TestAuthMount {
public:
  TestAuthMount(const Vault::Client &client, std::string path,
                const std::string &type)
      : auth_(client), path_(std::move(path)) {
    auth_.disable(path_);
    REQUIRE(auth_.enable(path_, {{"type", type}}));
  }
  ~TestAuthMount() { auth_.disable(path_); }
  TestAuthMount(const TestAuthMount &) = delete;
  TestAuthMount &operator=(const TestAuthMount &) = delete;

  [[nodiscard]] const Vault::Path &path() const { return path_; }

private:
  Vault::Sys::Auth auth_;
  Vault::Path path_;
};
} // namespace

TEST_CASE("AppRole properties, local secret IDs and tidy") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestAuthMount mount(vaultClient, "libvault-approle", "approle");
  Vault::AppRole appRole(vaultClient, mount.path());
  const Vault::Path role{"app"};

  REQUIRE(appRole.create(role, {{"token_ttl", "1h"}}));
  REQUIRE(appRole.updateRoleProperty(role, Vault::Path{"period"},
                                     {{"period", 600}}));
  REQUIRE(parse(appRole.getRoleProperty(
              role, Vault::Path{"period"}))["data"]["period"] == 600);
  REQUIRE(appRole.deleteRoleProperty(role, Vault::Path{"/period"}));
  REQUIRE(parse(appRole.readLocalSecretIds(role))["data"].contains(
      "local_secret_ids"));

  // Tidying must not create a secret ID, as the old tidy(role) did.
  REQUIRE(appRole.tidySecretIds());
  REQUIRE_FALSE(appRole.listSecretAccessors(role));

  // Log in through a strategy at the same custom mount.
  const std::string roleId = parse(appRole.getRoleId(role))["data"]["role_id"];
  const std::string secretId =
      parse(appRole.generateSecretId(role, {}))["data"]["secret_id"];
  Vault::AppRoleStrategy strategy(Vault::RoleId{roleId},
                                  Vault::SecretId{secretId}, mount.path());
  Vault::Config config = Vault::ConfigBuilder()
                             .withDebug(false)
                             .withTlsEnabled(false)
                             .withHost(Vault::Host{"localhost"})
                             .build();
  Vault::Client client(config, strategy);
  REQUIRE(client.is_authenticated());
}

TEST_CASE("UserPass at a custom mount") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestAuthMount mount(vaultClient, "libvault-userpass", "userpass");
  Vault::UserPass userPass(vaultClient, mount.path());
  const Vault::Path user{"libvault"};

  REQUIRE(userPass.createUser(user, {{"password", "secret"}}));
  REQUIRE(parse(userPass.listUsers())["data"]["keys"].size() == 1);
  REQUIRE(
      parse(userPass.login(user, {{"password", "secret"}}))["auth"].contains(
          "client_token"));
  REQUIRE(userPass.deleteUser(user));
}

TEST_CASE("GitHub team and user mappings") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestAuthMount mount(vaultClient, "libvault-github", "github");
  Vault::GitHub github(vaultClient, mount.path());
  const Vault::Path team{"dev"};
  const Vault::Path user{"octocat"};

  // Without organization_id, Vault looks the organization up on GitHub.
  REQUIRE(
      github.configure({{"organization", "libvault"}, {"organization_id", 1}}));
  REQUIRE(github.mapGithubTeams(team, {{"value", "default"}}));
  REQUIRE(github.mapGithubUsers(user, {{"value", "default"}}));
  REQUIRE(parse(github.listTeamMappings())["data"]["keys"].size() == 1);
  REQUIRE(parse(github.listUserMappings())["data"]["keys"].size() == 1);
  REQUIRE(github.deleteTeamMapping(team));
  REQUIRE(github.deleteUserMapping(user));
  REQUIRE_FALSE(github.listTeamMappings());
}

TEST_CASE("Auth method configuration that needs no identity provider") {
  Vault::Client vaultClient = TestHelpers::Token::login();

  SECTION("radius") {
    TestAuthMount mount(vaultClient, "libvault-radius", "radius");
    Vault::Radius radius(vaultClient, mount.path());
    REQUIRE(radius.configure({{"host", "127.0.0.1"}, {"secret", "s"}}));
    REQUIRE(parse(radius.readConfig())["data"]["host"] == "127.0.0.1");
    REQUIRE(radius.registerUser(Vault::Path{"u"}, {{"policies", "default"}}));
    REQUIRE(radius.updateUser(Vault::Path{"u"}, {{"policies", "admin"}}));
  }

  SECTION("cert") {
    TestAuthMount mount(vaultClient, "libvault-cert", "cert");
    Vault::Tls tls(vaultClient, mount.path());
    REQUIRE(tls.configure({{"enable_identity_alias_metadata", "true"}}));
    REQUIRE(parse(tls.readConfig())["data"]["enable_identity_alias_metadata"] ==
            true);
    REQUIRE_FALSE(tls.listCrls());
  }

  SECTION("aws") {
    TestAuthMount mount(vaultClient, "libvault-aws", "aws");
    Vault::AWS::Auth aws(vaultClient, mount.path());
    REQUIRE(aws.configureIdentityAccessListTidy({{"safety_buffer", "48h"}}));
    REQUIRE(parse(aws.readIdentityAccessListTidy())["data"]["safety_buffer"] ==
            172800);
    REQUIRE(aws.deleteIdentityAccessListTidy());
    REQUIRE(aws.configureRoleTagDenyListTidy({{"safety_buffer", "48h"}}));
    REQUIRE(aws.readRoleTagDenyListTidy());
    REQUIRE(aws.deleteRoleTagDenyListTidy());
    REQUIRE_FALSE(aws.listIdentityAccessList());
    REQUIRE_FALSE(aws.listRoleTagDenyList());
  }

  SECTION("oci") {
    TestAuthMount mount(vaultClient, "libvault-oci", "oci");
    Vault::OCI oci(vaultClient, mount.path());
    REQUIRE(
        oci.configure({{"home_tenancy_id", "ocid1.tenancy.oc1..libvault"}}));
    REQUIRE(oci.readConfig());
    REQUIRE(oci.deleteConfig());
  }

  SECTION("okta") {
    TestAuthMount mount(vaultClient, "libvault-okta", "okta");
    Vault::Okta okta(vaultClient, mount.path());
    REQUIRE(okta.configure({{"org_name", "libvault"}}));
    REQUIRE(okta.registerUser(Vault::Path{"u"}, {{"policies", "default"}}));
    REQUIRE(okta.updateUser(Vault::Path{"u"}, {{"policies", "admin"}}));
    REQUIRE(okta.registerGroup(Vault::Path{"g"}, {{"policies", "default"}}));
    REQUIRE(okta.updateGroup(Vault::Path{"g"}, {{"policies", "admin"}}));
  }
}
