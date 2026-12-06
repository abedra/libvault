#include <catch2/catch_test_macros.hpp>
#include <optional>
#include <string>
#include <vector>

#include "json.hpp"

#include "../TestHelpers.h"
#include "VaultClient.h"

// Secrets engines that front an external service. The dev server stores their
// configuration and roles without contacting the service, so these tests cover
// everything up to the calls that would reach it.

using TestHelpers::parse;
using TestHelpers::TestMount;

namespace {
std::vector<std::string> keys(const std::optional<std::string> &response) {
  return parse(response)["data"]["keys"];
}
} // namespace

TEST_CASE("AWS secrets configuration and roles") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-aws-secrets", "aws");
  Vault::AWS::Secrets aws(vaultClient, mount.mount());
  const Vault::Path role{"libvault"};

  REQUIRE(aws.configureRoot({{"access_key", "AKIALIBVAULT"},
                             {"secret_key", "secret"},
                             {"region", "us-east-1"}}));
  REQUIRE(parse(aws.readRoot())["data"]["access_key"] == "AKIALIBVAULT");
  REQUIRE(aws.configureLease({{"lease", "1h"}, {"lease_max", "2h"}}));
  REQUIRE(parse(aws.readLease())["data"]["lease"] == "1h0m0s");

  REQUIRE(aws.createRole(
      role, {{"credential_type", "iam_user"},
             {"policy_arns", std::vector<std::string>{
                                 "arn:aws:iam::aws:policy/ReadOnlyAccess"}}}));
  REQUIRE(aws.updateRole(role, {{"credential_type", "iam_user"},
                                {"default_sts_ttl", 0},
                                {"policy_arns", std::vector<std::string>{
                                                    "arn:aws:iam::aws:policy/"
                                                    "AdministratorAccess"}}}));
  REQUIRE(parse(aws.readRole(role))["data"]["policy_arns"][0] ==
          "arn:aws:iam::aws:policy/AdministratorAccess");
  REQUIRE(keys(aws.listRoles()) == std::vector<std::string>{"libvault"});
  REQUIRE(aws.deleteRole(role));
  REQUIRE_FALSE(aws.listRoles());
  REQUIRE_FALSE(aws.listStaticRoles());
}

TEST_CASE("Azure secrets configuration") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-azure-secrets", "azure");
  Vault::Azure::Secrets azure(vaultClient, mount.mount());

  REQUIRE(azure.configure({{"subscription_id", "libvault-subscription"},
                           {"tenant_id", "libvault-tenant"},
                           {"client_id", "libvault-client"},
                           {"client_secret", "secret"}}));
  REQUIRE(parse(azure.readConfiguration())["data"]["subscription_id"] ==
          "libvault-subscription");
  REQUIRE_FALSE(azure.listRoles());
  REQUIRE_FALSE(azure.listStaticRoles());
  REQUIRE(azure.deleteConfiguration());
}

TEST_CASE("Google Cloud secrets configuration") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-gcp-secrets", "gcp");
  Vault::GoogleCloud::Secrets gcp(vaultClient, mount.mount());

  REQUIRE(gcp.configure({{"ttl", 600}, {"max_ttl", 1200}}));
  REQUIRE(parse(gcp.readConfig())["data"]["ttl"] == 600);
  REQUIRE_FALSE(gcp.listRolesets());
  REQUIRE_FALSE(gcp.listStaticAccounts());
  REQUIRE_FALSE(gcp.listImpersonatedAccounts());
}

TEST_CASE("Google Cloud KMS configuration") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-gcpkms", "gcpkms");
  Vault::GoogleCloudKms kms(vaultClient, mount.mount());

  REQUIRE(kms.configure(
      {{"scopes", std::vector<std::string>{
                      "https://www.googleapis.com/auth/cloudkms"}}}));
  REQUIRE(parse(kms.readConfiguration())["data"]["scopes"][0] ==
          "https://www.googleapis.com/auth/cloudkms");
  REQUIRE_FALSE(kms.listKeys());
  REQUIRE(kms.deleteConfiguration());
}

TEST_CASE("Kubernetes secrets configuration and roles") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-kubernetes", "kubernetes");
  Vault::KubernetesSecrets kubernetes(vaultClient, mount.mount());
  const Vault::Path role{"libvault"};

  REQUIRE(kubernetes.configure({{"kubernetes_host", "https://127.0.0.1:6443"},
                                {"service_account_jwt", "libvault"},
                                {"disable_local_ca_jwt", "true"}}));
  REQUIRE(parse(kubernetes.readConfiguration())["data"]["kubernetes_host"] ==
          "https://127.0.0.1:6443");

  REQUIRE(kubernetes.createRole(
      role, {{"allowed_kubernetes_namespaces", std::vector<std::string>{"*"}},
             {"service_account_name", "default"}}));
  REQUIRE(kubernetes.updateRole(role, {{"token_default_ttl", "10m"}}));
  REQUIRE(parse(kubernetes.readRole(role))["data"]["token_default_ttl"] == 600);
  REQUIRE(keys(kubernetes.listRoles()) == std::vector<std::string>{"libvault"});
  REQUIRE(kubernetes.deleteRole(role));
  REQUIRE(kubernetes.deleteConfiguration());
  REQUIRE_FALSE(kubernetes.readConfiguration());
}

TEST_CASE("Terraform Cloud checks its token when configured") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-terraform", "terraform");
  Vault::TerraformCloud terraform(vaultClient, mount.mount());

  // Vault pings Terraform Cloud with the token before storing it, so with no
  // Terraform Cloud to reach, the configuration is refused.
  REQUIRE_FALSE(terraform.configure(
      {{"token", "libvault"}, {"address", "https://127.0.0.1"}}));
  REQUIRE_FALSE(terraform.readConfiguration());
  REQUIRE_FALSE(terraform.listRoles());
}

TEST_CASE("MongoDB Atlas configuration and roles") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-mongodbatlas", "mongodbatlas");
  Vault::MongoDBAtlas atlas(vaultClient, mount.mount());
  const Vault::Path role{"libvault"};

  REQUIRE(atlas.configure({{"public_key", "public"}, {"private_key", "p"}}));
  REQUIRE(parse(atlas.readConfiguration())["data"]["public_key"] == "public");
  REQUIRE(atlas.createRole(
      role, {{"project_id", "libvault"},
             {"roles", std::vector<std::string>{"GROUP_READ_ONLY"}}}));
  REQUIRE(atlas.updateRole(
      role, {{"project_id", "libvault"},
             {"roles", std::vector<std::string>{"GROUP_OWNER"}}}));
  REQUIRE(parse(atlas.readRole(role))["data"]["roles"][0] == "GROUP_OWNER");
  REQUIRE(keys(atlas.listRoles()) == std::vector<std::string>{"libvault"});
  REQUIRE(atlas.deleteRole(role));
}

TEST_CASE("OpenLDAP configuration and dynamic roles") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-openldap", "openldap");
  Vault::OpenLDAP ldap(vaultClient, mount.mount());
  const Vault::Path role{"libvault"};

  REQUIRE(ldap.configure({{"binddn", "cn=admin,dc=libvault,dc=test"},
                          {"bindpass", "secret"},
                          {"url", "ldap://127.0.0.1"}}));
  REQUIRE(parse(ldap.readConfiguration())["data"]["binddn"] ==
          "cn=admin,dc=libvault,dc=test");

  const std::string ldif = "dn: cn={{.Username}},dc=libvault,dc=test\n"
                           "objectClass: person\n"
                           "userPassword: {{.Password}}\n";
  REQUIRE(ldap.createRole(role, {{"creation_ldif", ldif},
                                 {"deletion_ldif", "dn: cn={{.Username}}\n"
                                                   "changetype: delete\n"}}));
  REQUIRE(ldap.updateRole(role, {{"default_ttl", "10m"}}));
  REQUIRE(parse(ldap.readRole(role))["data"]["default_ttl"] == 600);
  REQUIRE(keys(ldap.listRoles()) == std::vector<std::string>{"libvault"});
  REQUIRE(ldap.deleteRole(role));
  REQUIRE_FALSE(ldap.listStaticRoles());
  REQUIRE_FALSE(ldap.listLibrarySets());
  REQUIRE(ldap.deleteConfiguration());
}

TEST_CASE("Active Directory configuration") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-ad", "ad");
  Vault::ActiveDirectory ad(vaultClient, mount.mount());

  REQUIRE(ad.createConfig({{"binddn", "cn=admin,dc=libvault,dc=test"},
                           {"bindpass", "secret"},
                           {"url", "ldap://127.0.0.1"}}));
  REQUIRE(parse(ad.readConfig())["data"]["binddn"] ==
          "cn=admin,dc=libvault,dc=test");
  REQUIRE_FALSE(ad.readRoles());
  REQUIRE_FALSE(ad.readServiceAccounts());
  REQUIRE(ad.deleteConfig());
}

TEST_CASE("Consul Nomad and AliCloud roles") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  const Vault::Path role{"libvault"};

  SECTION("consul") {
    TestMount mount(vaultClient, "libvault-consul-roles", "consul");
    Vault::Consul consul(vaultClient, mount.mount());
    REQUIRE(consul.createRole(
        role, {{"policies", std::vector<std::string>{"readonly"}}}));
    REQUIRE(consul.updateRole(
        role, {{"policies", std::vector<std::string>{"admin"}}}));
    REQUIRE(parse(consul.readRole(role))["data"]["consul_policies"][0] ==
            "admin");
    REQUIRE(keys(consul.listRoles()) == std::vector<std::string>{"libvault"});
    REQUIRE(consul.deleteRole(role));
  }

  SECTION("nomad") {
    TestMount mount(vaultClient, "libvault-nomad-roles", "nomad");
    Vault::Nomad nomad(vaultClient, mount.mount());
    REQUIRE(nomad.configureAccess(
        {{"address", "http://127.0.0.1:4646"}, {"token", "libvault"}}));
    REQUIRE(parse(nomad.readAccessConfiguration())["data"]["address"] ==
            "http://127.0.0.1:4646");
    REQUIRE(nomad.configureLease({{"ttl", 60}}));
    REQUIRE(nomad.deleteLeaseConfiguration());
    REQUIRE(nomad.createRole(
        role, {{"policies", std::vector<std::string>{"readonly"}}}));
    REQUIRE(
        nomad.updateRole(role, {{"policies", std::vector<std::string>{"a"}}}));
    REQUIRE(parse(nomad.readRole(role))["data"]["policies"][0] == "a");
    REQUIRE(keys(nomad.listRoles()) == std::vector<std::string>{"libvault"});
    REQUIRE(nomad.deleteRole(role));
  }

  SECTION("alicloud") {
    TestMount mount(vaultClient, "libvault-alicloud-roles", "alicloud");
    Vault::AliCloud::Secrets alicloud(vaultClient, mount.mount());
    REQUIRE(alicloud.createRole(
        role, {{"remote_policies",
                std::vector<std::string>{"name:AliyunOSSReadOnlyAccess,"
                                         "type:System"}}}));
    REQUIRE(parse(alicloud.readRole(role))["data"].contains("remote_policies"));
    REQUIRE(keys(alicloud.listRoles()) == std::vector<std::string>{"libvault"});
    REQUIRE(alicloud.deleteRole(role));
  }
}

TEST_CASE("RabbitMQ roles and lease configuration") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-rabbitmq", "rabbitmq");
  Vault::RabbitMq rabbitmq(vaultClient, mount.mount());
  const Vault::Path role{"libvault"};

  REQUIRE(
      rabbitmq.configureConnection({{"connection_uri", "http://rabbitmq:15672"},
                                    {"username", "guest"},
                                    {"password", "guest"}}));
  REQUIRE(rabbitmq.configureLease({{"ttl", 600}, {"max_ttl", 1200}}));
  REQUIRE(parse(rabbitmq.readLeaseConfiguration())["data"]["ttl"] == 600);
  REQUIRE(rabbitmq.createRole(role, {{"tags", "management"}}));
  REQUIRE(rabbitmq.updateRole(role, {{"tags", "monitoring"}}));
  REQUIRE(parse(rabbitmq.readRole(role))["data"]["tags"] == "monitoring");
  REQUIRE(keys(rabbitmq.listRoles()) == std::vector<std::string>{"libvault"});
  auto credentials = parse(rabbitmq.generateCredentials(role));
  REQUIRE_FALSE(credentials["data"]["username"].get<std::string>().empty());
  REQUIRE(rabbitmq.deleteRole(role));
}

TEST_CASE("Database connections, roles and static roles") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-database", "database");
  Vault::Database database(vaultClient, mount.mount());
  const Vault::Path connection{"postgres"};
  const Vault::Path role{"reader"};
  const Vault::Path staticRole{"static"};

  REQUIRE(database.configureConnection(
      connection, {{"plugin_name", "postgresql-database-plugin"},
                   {"allowed_roles", "*"},
                   {"connection_url", "postgresql://{{username}}:{{password}}"
                                      "@postgres:5432/vault?sslmode=disable"},
                   {"username", "postgres"},
                   {"password", "postgres"}}));
  REQUIRE(parse(database.readConnection(connection))["data"]["plugin_name"] ==
          "postgresql-database-plugin");
  REQUIRE(keys(database.listConnections()) ==
          std::vector<std::string>{"postgres"});
  REQUIRE(database.resetConnection(connection));
  REQUIRE(database.reloadPlugin(Vault::Path{"postgresql-database-plugin"}));

  REQUIRE(database.createRole(
      role,
      {{"db_name", "postgres"},
       {"creation_statements",
        R"(CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';)"}}));
  REQUIRE(database.updateRole(
      role,
      {{"db_name", "postgres"},
       {"default_ttl", "10m"},
       {"creation_statements",
        R"(CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';)"}}));
  REQUIRE(parse(database.readRole(role))["data"]["default_ttl"] == 600);
  REQUIRE(keys(database.listRoles()) == std::vector<std::string>{"reader"});

  // A static role manages an existing database user: use one the dynamic
  // role just created.
  const std::string username =
      parse(database.generateCredentials(role))["data"]["username"];
  REQUIRE(database.createStaticRole(staticRole, {{"db_name", "postgres"},
                                                 {"username", username},
                                                 {"rotation_period", "1h"}}));
  REQUIRE(database.updateStaticRole(staticRole, {{"db_name", "postgres"},
                                                 {"username", username},
                                                 {"rotation_period", "2h"}}));
  REQUIRE(parse(database.readStaticRole(
              staticRole))["data"]["rotation_period"] == 7200);
  REQUIRE(keys(database.listStaticRoles()) ==
          std::vector<std::string>{"static"});
  const std::string before =
      parse(database.getStaticCredentials(staticRole))["data"]["password"];
  REQUIRE(database.rotateStaticCredentials(staticRole));
  REQUIRE(parse(database.getStaticCredentials(
              staticRole))["data"]["password"] != before);
  REQUIRE(database.deleteStaticRole(staticRole));

  // Revoke the credentials while the connection that can drop them exists.
  REQUIRE(Vault::Sys::Leases(vaultClient)
              .revokePrefix(Vault::Path{mount.mount().value()}, {}));
  REQUIRE(database.deleteRole(role));
  REQUIRE(database.deleteConnection(connection));
  REQUIRE_FALSE(database.listConnections());
}
