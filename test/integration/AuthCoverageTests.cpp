#include <algorithm>
#include <catch2/catch_test_macros.hpp>
#include <optional>
#include <string>
#include <vector>

#include "json.hpp"

#include "TestHelpers.h"
#include "VaultClient.h"

// Auth method configuration, roles, users and groups. The dev server stores
// these without contacting the identity provider; logging in through most of
// these methods needs the provider and is left out.

using TestHelpers::parse;
using TestHelpers::TestAuthMount;
using TestHelpers::TestMount;

namespace {
std::vector<std::string> keys(const std::optional<std::string> &response) {
  return parse(response)["data"]["keys"];
}

// Vault answers a lookup of a secret ID it does not have with an empty 204.
bool gone(const std::optional<std::string> &response) {
  return !response || response->empty();
}

bool contains(const std::vector<std::string> &values,
              const std::string &value) {
  return std::find(values.begin(), values.end(), value) != values.end();
}

// A certificate authority whose certificate and CRL stand in where an auth
// method needs real ones.
class TestCa {
public:
  explicit TestCa(const Vault::Client &client)
      : mount_(client, "libvault-auth-ca", "pki"),
        pki_(client, mount_.mount()) {
    auto root = parse(pki_.generateRootIssuer(
        Vault::Path{"internal"}, {{"common_name", "libvault.test"}}));
    certificate_ = root["data"]["certificate"];
    crl_ = pki_.readIssuerCrlPem(Vault::Path{"default"}).value();
  }

  [[nodiscard]] const std::string &certificate() const { return certificate_; }
  [[nodiscard]] const std::string &crl() const { return crl_; }

private:
  TestMount mount_;
  Vault::Pki pki_;
  std::string certificate_;
  std::string crl_;
};
} // namespace

TEST_CASE("AppRole roles and secret IDs") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestAuthMount mount(vaultClient, "libvault-approle-ids", "approle");
  Vault::AppRole appRole(vaultClient, mount.path());
  const Vault::Path role{"libvault"};

  REQUIRE(appRole.create(role, {{"token_ttl", "1h"}}));
  REQUIRE(appRole.update(role, {{"token_ttl", "2h"}}));
  REQUIRE(parse(appRole.read(role))["data"]["token_ttl"] == 7200);
  REQUIRE(contains(keys(appRole.list()), "libvault"));
  REQUIRE(appRole.updateRoleId(role, {{"role_id", "libvault-role-id"}}));
  REQUIRE(parse(appRole.getRoleId(role))["data"]["role_id"] ==
          "libvault-role-id");

  auto generated = parse(appRole.generateSecretId(role, {}))["data"];
  const std::string secretId = generated["secret_id"];
  const std::string accessor = generated["secret_id_accessor"];
  REQUIRE(parse(appRole.readSecretId(
              role, {{"secret_id", secretId}}))["data"]["secret_id_accessor"] ==
          accessor);
  REQUIRE(parse(appRole.readSecretIdAccessor(
              role, {{"secret_id_accessor",
                      accessor}}))["data"]["secret_id_accessor"] == accessor);
  REQUIRE(appRole.destroySecretIdAccessor(role,
                                          {{"secret_id_accessor", accessor}}));
  REQUIRE(gone(appRole.readSecretId(role, {{"secret_id", secretId}})));

  REQUIRE(parse(appRole.customSecretId(
              role, {{"secret_id", "libvault"}}))["data"]["secret_id"] ==
          "libvault");
  REQUIRE(appRole.destroySecretId(role, {{"secret_id", "libvault"}}));
  REQUIRE(gone(appRole.readSecretId(role, {{"secret_id", "libvault"}})));

  REQUIRE(appRole.del(role));
  REQUIRE_FALSE(appRole.read(role));
}

TEST_CASE("UserPass user updates") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestAuthMount mount(vaultClient, "libvault-userpass-updates", "userpass");
  Vault::UserPass userPass(vaultClient, mount.path());
  const Vault::Path user{"libvault"};

  REQUIRE(userPass.createUser(user, {{"password", "first"}}));
  REQUIRE(userPass.updateUser(user, {{"token_ttl", "1h"}}));
  REQUIRE(userPass.updatePolicy(user, {{"token_policies", "admin"}}));
  auto read = parse(userPass.readUser(user))["data"];
  REQUIRE(read["token_ttl"] == 3600);
  REQUIRE(read["token_policies"][0] == "admin");
  REQUIRE(userPass.updatePassword(user, {{"password", "second"}}));
  REQUIRE_FALSE(userPass.login(user, {{"password", "first"}}));
  REQUIRE(userPass.login(user, {{"password", "second"}}));
}

TEST_CASE("GitHub Okta and RADIUS reads and deletes") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  const Vault::Path name{"libvault"};

  SECTION("github") {
    TestAuthMount mount(vaultClient, "libvault-github-reads", "github");
    Vault::GitHub github(vaultClient, mount.path());
    REQUIRE(github.configure(
        {{"organization", "libvault"}, {"organization_id", 1}}));
    REQUIRE(parse(github.readConfig())["data"]["organization"] == "libvault");
    REQUIRE(github.mapGithubTeams(name, {{"value", "default"}}));
    REQUIRE(parse(github.readTeamMapping(name))["data"]["value"] == "default");
    REQUIRE(github.mapGithubUsers(name, {{"value", "admin"}}));
    REQUIRE(parse(github.readUserMapping(name))["data"]["value"] == "admin");
  }

  SECTION("okta") {
    TestAuthMount mount(vaultClient, "libvault-okta-reads", "okta");
    Vault::Okta okta(vaultClient, mount.path());
    REQUIRE(okta.configure({{"org_name", "libvault"}}));
    REQUIRE(parse(okta.readConfig())["data"]["org_name"] == "libvault");
    REQUIRE(okta.registerUser(name, {{"policies", "default"}}));
    REQUIRE(okta.registerGroup(name, {{"policies", "admin"}}));
    REQUIRE(parse(okta.readUser(name))["data"]["policies"][0] == "default");
    REQUIRE(parse(okta.readGroup(name))["data"]["policies"][0] == "admin");
    REQUIRE(keys(okta.listUsers()) == std::vector<std::string>{"libvault"});
    REQUIRE(keys(okta.listGroups()) == std::vector<std::string>{"libvault"});
    REQUIRE(okta.deleteUser(name));
    REQUIRE(okta.deleteGroup(name));
    // No push verification was started with this nonce.
    REQUIRE_FALSE(okta.verify(Vault::Path{"libvault-nonce"}));
  }

  SECTION("radius") {
    TestAuthMount mount(vaultClient, "libvault-radius-reads", "radius");
    Vault::Radius radius(vaultClient, mount.path());
    REQUIRE(radius.configure({{"host", "127.0.0.1"}, {"secret", "s"}}));
    REQUIRE(radius.registerUser(name, {{"policies", "default"}}));
    REQUIRE(parse(radius.readUser(name))["data"]["policies"][0] == "default");
    REQUIRE(keys(radius.listUsers()) == std::vector<std::string>{"libvault"});
    REQUIRE(radius.deleteUser(name));
  }
}

TEST_CASE("TLS certificate roles and CRLs") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestCa ca(vaultClient);
  TestAuthMount mount(vaultClient, "libvault-cert-roles", "cert");
  Vault::Tls tls(vaultClient, mount.path());
  const Vault::Path name{"libvault"};

  REQUIRE(tls.createRole(name, {{"certificate", ca.certificate()},
                                {"token_policies", "default"}}));
  REQUIRE(tls.updateRole(
      name, {{"certificate", ca.certificate()}, {"token_policies", "admin"}}));
  REQUIRE(parse(tls.readRole(name))["data"]["token_policies"][0] == "admin");
  REQUIRE(keys(tls.listRoles()) == std::vector<std::string>{"libvault"});

  REQUIRE(tls.createCrl(name, {{"crl", ca.crl()}}));
  REQUIRE(parse(tls.readCrl(name))["data"].contains("serials"));
  REQUIRE(keys(tls.listCrls()) == std::vector<std::string>{"libvault"});
  REQUIRE(tls.deleteCrl(name));
  REQUIRE(tls.deleteRole(name));
}

TEST_CASE("AWS auth configuration, roles and role tags") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestCa ca(vaultClient);
  TestAuthMount mount(vaultClient, "libvault-aws-auth", "aws");
  Vault::AWS::Auth aws(vaultClient, mount.path());

  REQUIRE(aws.configure({{"access_key", "AKIALIBVAULT"},
                         {"secret_key", "secret"},
                         {"region", "us-east-1"}}));
  REQUIRE(parse(aws.readConfig())["data"]["access_key"] == "AKIALIBVAULT");
  REQUIRE(aws.configureIdentity({{"iam_alias", "role_id"}}));
  REQUIRE(parse(aws.readIdentityConfiguration())["data"]["iam_alias"] ==
          "role_id");

  const Vault::Path certificate{"libvault"};
  REQUIRE(aws.createCertificateConfiguration(
      certificate, {{"aws_public_cert", ca.certificate()}}));
  REQUIRE(parse(aws.readCertificateConfiguration(
              certificate))["data"]["aws_public_cert"]
              .get<std::string>()
              .find("BEGIN CERTIFICATE") != std::string::npos);
  REQUIRE(contains(keys(aws.listCertificateConfigurations()), "libvault"));
  REQUIRE(aws.deleteCertificateConfiguration(certificate));

  const Vault::Path account{"123456789012"};
  REQUIRE(aws.createSTSRole(
      account, {{"sts_role", "arn:aws:iam::123456789012:role/libvault"}}));
  REQUIRE(parse(aws.readSTSRole(account))["data"]["sts_role"] ==
          "arn:aws:iam::123456789012:role/libvault");
  REQUIRE(keys(aws.listSTSRoles()) ==
          std::vector<std::string>{account.value()});
  REQUIRE(aws.deleteSTSRole(account));

  // Resolving the principal's unique ID would call AWS.
  const Vault::Path iamRole{"iam"};
  REQUIRE(aws.createRole(
      iamRole,
      {{"auth_type", "iam"},
       {"resolve_aws_unique_ids", "false"},
       {"bound_iam_principal_arn",
        std::vector<std::string>{"arn:aws:iam::123456789012:role/libvault"}}}));
  REQUIRE(aws.updateRole(iamRole, {{"token_ttl", "10m"}}));
  REQUIRE(parse(aws.readRole(iamRole))["data"]["token_ttl"] == 600);

  // Role tags are signed by Vault, so they need no AWS call either.
  const Vault::Path ec2Role{"ec2"};
  REQUIRE(aws.createRole(ec2Role, {{"auth_type", "ec2"},
                                   {"bound_ami_id", "ami-libvault"},
                                   {"role_tag", "VaultRole"}}));
  REQUIRE(contains(keys(aws.listRoles()), "ec2"));
  const std::string tag =
      parse(aws.createRoleTags(ec2Role, {}))["data"]["tag_value"];
  REQUIRE(aws.denyRoleTag(Vault::Path{tag}));
  REQUIRE(parse(aws.readRoleTagDenyList(Vault::Path{tag}))["data"].contains(
      "expiration_time"));
  REQUIRE(keys(aws.listRoleTagDenyList()).size() == 1);
  REQUIRE(aws.deleteRoleTagDenyList(Vault::Path{tag}));
  REQUIRE(aws.tidyRoleTagDenyList({}));
  REQUIRE(aws.tidyIdentityAccessList({}));
  REQUIRE_FALSE(aws.readIdentityAccessList(Vault::Path{"i-libvault"}));

  REQUIRE(aws.deleteRole(iamRole));
  REQUIRE(aws.deleteRole(ec2Role));
  REQUIRE(aws.deleteConfig());
}

TEST_CASE("Cloud auth method configuration and roles") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  const Vault::Path role{"libvault"};

  SECTION("azure") {
    TestAuthMount mount(vaultClient, "libvault-azure-auth", "azure");
    Vault::Azure::Auth azure(vaultClient, mount.path());
    REQUIRE(azure.configure({{"tenant_id", "libvault-tenant"},
                             {"resource", "https://management.azure.com/"}}));
    REQUIRE(parse(azure.readConfig())["data"]["tenant_id"] ==
            "libvault-tenant");
    REQUIRE(azure.createRole(
        role, {{"bound_subscription_ids",
                std::vector<std::string>{"libvault-subscription"}}}));
    REQUIRE(azure.updateRole(
        role, {{"bound_subscription_ids",
                std::vector<std::string>{"libvault-subscription"}},
               {"token_ttl", "10m"}}));
    REQUIRE(parse(azure.readRole(role))["data"]["token_ttl"] == 600);
    REQUIRE(keys(azure.listRoles()) == std::vector<std::string>{"libvault"});
    REQUIRE(azure.deleteRole(role));
    REQUIRE(azure.deleteConfig());
  }

  SECTION("gcp") {
    TestAuthMount mount(vaultClient, "libvault-gcp-auth", "gcp");
    Vault::GoogleCloud::Auth gcp(vaultClient, mount.path());
    REQUIRE(gcp.configure({{"iam_alias", "role_id"}}));
    REQUIRE(parse(gcp.readConfig())["data"]["iam_alias"] == "role_id");
    REQUIRE(gcp.createRole(
        role, {{"type", "iam"},
               {"bound_service_accounts",
                std::vector<std::string>{"a@libvault.iam.gserviceaccount.com"}},
               {"add_group_aliases", "false"}}));
    REQUIRE(gcp.editIAMServiceAccount(
        role, {{"add", std::vector<std::string>{
                           "b@libvault.iam.gserviceaccount.com"}}}));
    REQUIRE(
        parse(gcp.readRole(role))["data"]["bound_service_accounts"].size() ==
        2);
    REQUIRE(gcp.updateRole(role, {{"token_ttl", "10m"}}));

    const Vault::Path gceRole{"gce"};
    REQUIRE(gcp.createRole(
        gceRole, {{"type", "gce"},
                  {"bound_projects", std::vector<std::string>{"libvault"}}}));
    REQUIRE(gcp.editGCERolesLabel(
        gceRole, {{"add", std::vector<std::string>{"team:libvault"}}}));
    REQUIRE(parse(gcp.readRole(gceRole))["data"]["bound_labels"]["team"] ==
            "libvault");
    REQUIRE(keys(gcp.listRoles()).size() == 2);
    REQUIRE(gcp.deleteRole(gceRole));
    REQUIRE(gcp.deleteRole(role));
  }

  SECTION("alicloud") {
    TestAuthMount mount(vaultClient, "libvault-alicloud-auth", "alicloud");
    Vault::AliCloud::Auth alicloud(vaultClient, mount.path());
    REQUIRE(alicloud.createRole(
        role, {{"arn", "acs:ram::5138828231865461:role/libvault"}}));
    REQUIRE(alicloud.updateRole(
        role, {{"arn", "acs:ram::5138828231865461:role/libvault"},
               {"token_ttl", "10m"}}));
    REQUIRE(parse(alicloud.readRole(role))["data"]["token_ttl"] == 600);
    REQUIRE(keys(alicloud.listRoles()) == std::vector<std::string>{"libvault"});
    REQUIRE(alicloud.deleteRole(role));
  }

  SECTION("oci") {
    TestAuthMount mount(vaultClient, "libvault-oci-roles", "oci");
    Vault::OCI oci(vaultClient, mount.path());
    REQUIRE(
        oci.configure({{"home_tenancy_id", "ocid1.tenancy.oc1..libvault"}}));
    REQUIRE(oci.createRole(
        role, {{"ocid_list",
                std::vector<std::string>{"ocid1.group.oc1..libvault"}}}));
    REQUIRE(oci.updateRole(
        role,
        {{"ocid_list", std::vector<std::string>{"ocid1.group.oc1..libvault"}},
         {"token_ttl", "10m"}}));
    REQUIRE(parse(oci.readRole(role))["data"]["token_ttl"] == 600);
    REQUIRE(keys(oci.listRoles()) == std::vector<std::string>{"libvault"});
    REQUIRE(oci.deleteRole(role));
  }

  SECTION("cf") {
    TestCa ca(vaultClient);
    TestAuthMount mount(vaultClient, "libvault-cf", "cf");
    Vault::CloudFoundry cf(vaultClient, mount.path());
    // Vault calls the Cloud Foundry API before storing the configuration, so
    // with none to reach, it is refused. Roles need no configuration.
    REQUIRE_FALSE(cf.configure({{"identity_ca_certificates",
                                 std::vector<std::string>{ca.certificate()}},
                                {"cf_api_addr", "https://127.0.0.1"},
                                {"cf_username", "libvault"},
                                {"cf_password", "secret"}}));
    REQUIRE(cf.createRole(
        role, {{"bound_application_ids", std::vector<std::string>{"app"}}}));
    REQUIRE(cf.updateRole(
        role, {{"bound_application_ids", std::vector<std::string>{"app"}},
               {"token_ttl", "10m"}}));
    REQUIRE(parse(cf.readRole(role))["data"]["token_ttl"] == 600);
    REQUIRE(keys(cf.listRoles()) == std::vector<std::string>{"libvault"});
    REQUIRE(cf.deleteRole(role));
    REQUIRE(cf.deleteConfig());
  }

  SECTION("kubernetes") {
    TestAuthMount mount(vaultClient, "libvault-kubernetes-auth", "kubernetes");
    Vault::Kubernetes kubernetes(vaultClient, mount.path());
    REQUIRE(kubernetes.configure({{"kubernetes_host", "https://127.0.0.1:6443"},
                                  {"disable_local_ca_jwt", "true"}}));
    REQUIRE(parse(kubernetes.readConfig())["data"]["kubernetes_host"] ==
            "https://127.0.0.1:6443");
    REQUIRE(kubernetes.createRole(
        role,
        {{"bound_service_account_names", std::vector<std::string>{"default"}},
         {"bound_service_account_namespaces",
          std::vector<std::string>{"default"}}}));
    REQUIRE(kubernetes.updateRole(role, {{"bound_service_account_names",
                                          std::vector<std::string>{"default"}},
                                         {"bound_service_account_namespaces",
                                          std::vector<std::string>{"default"}},
                                         {"token_ttl", "10m"}}));
    REQUIRE(parse(kubernetes.readRole(role))["data"]["token_ttl"] == 600);
    REQUIRE(keys(kubernetes.listRoles()) ==
            std::vector<std::string>{"libvault"});
    REQUIRE(kubernetes.deleteRole(role));
  }
}

TEST_CASE("LDAP and Kerberos auth configuration, users and groups") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  const Vault::Path name{"libvault"};

  SECTION("ldap") {
    TestAuthMount mount(vaultClient, "libvault-ldap-auth", "ldap");
    Vault::Ldap ldap(vaultClient, mount.path());
    REQUIRE(ldap.configure({{"url", "ldap://127.0.0.1"},
                            {"userdn", "ou=users,dc=libvault,dc=test"}}));
    REQUIRE(parse(ldap.readConfig())["data"]["userdn"] ==
            "ou=users,dc=libvault,dc=test");
    REQUIRE(ldap.createGroup(name, {{"policies", "default"}}));
    REQUIRE(ldap.updateGroup(name, {{"policies", "admin"}}));
    REQUIRE(parse(ldap.readGroup(name))["data"]["policies"][0] == "admin");
    REQUIRE(keys(ldap.listGroups()) == std::vector<std::string>{"libvault"});
    REQUIRE(ldap.createUser(name, {{"policies", "default"}}));
    REQUIRE(ldap.updateUser(name, {{"policies", "admin"}}));
    REQUIRE(parse(ldap.readUser(name))["data"]["policies"][0] == "admin");
    REQUIRE(keys(ldap.listUsers()) == std::vector<std::string>{"libvault"});
    REQUIRE(ldap.deleteUser(name));
    REQUIRE(ldap.deleteGroup(name));
  }

  SECTION("kerberos") {
    TestAuthMount mount(vaultClient, "libvault-kerberos", "kerberos");
    Vault::Kerberos kerberos(vaultClient, mount.path());
    // A keytab holding its version header and one empty entry.
    const std::string keytab("\x05\x02\x00\x00\x00\x00", 6);
    REQUIRE(kerberos.configure({{"keytab", Vault::Base64::encode(keytab)},
                                {"service_account", "vault_svc"}}));
    REQUIRE(parse(kerberos.readConfig())["data"]["service_account"] ==
            "vault_svc");
    REQUIRE(kerberos.configureLdap({{"url", "ldap://127.0.0.1"}}));
    REQUIRE(parse(kerberos.readLdapConfig())["data"]["url"] ==
            "ldap://127.0.0.1");
    REQUIRE(kerberos.createGroup(name, {{"policies", "default"}}));
    REQUIRE(kerberos.updateGroup(name, {{"policies", "admin"}}));
    REQUIRE(parse(kerberos.readGroup(name))["data"]["policies"][0] == "admin");
    REQUIRE(keys(kerberos.listGroups()) ==
            std::vector<std::string>{"libvault"});
    REQUIRE(kerberos.deleteGroup(name));
  }
}
