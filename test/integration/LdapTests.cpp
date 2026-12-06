#include <catch2/catch_test_macros.hpp>
#include <optional>
#include <string>
#include <vector>

#include "json.hpp"

#include "TestHelpers.h"
#include "VaultClient.h"

// LDAP auth and the OpenLDAP secrets engine against the openldap service from
// docker/docker-compose.yml. Vault reaches it as ldap://openldap. The
// directory starts empty: the secrets engine's dynamic roles create the users
// the tests log in as and manage.

using TestHelpers::parse;
using TestHelpers::TestAuthMount;
using TestHelpers::TestMount;

namespace {
const std::string url = "ldap://openldap";
const std::string base = "dc=libvault,dc=test";
const std::string admin = "cn=admin,dc=libvault,dc=test";
const std::string adminPassword = "admin";

std::vector<std::string> keys(const std::optional<std::string> &response) {
  return parse(response)["data"]["keys"];
}

struct LdapUser {
  std::string name;
  std::string password;
  [[nodiscard]] std::string dn() const { return "cn=" + name + "," + base; }
};

// The OpenLDAP secrets engine, bound as the directory admin, with a dynamic
// role that creates people directly under the base DN.
class Directory {
public:
  explicit Directory(const Vault::Client &client)
      : mount_(client, "libvault-openldap-live", "openldap"),
        ldap_(client, mount_.mount()) {
    REQUIRE(ldap_.configure({{"binddn", admin},
                             {"bindpass", adminPassword},
                             {"url", url},
                             {"userdn", base},
                             {"userattr", "cn"}}));
    REQUIRE(ldap_.createRole(
        Vault::Path{"people"},
        {{"creation_ldif", "dn: cn={{.Username}}," + base +
                               "\nobjectClass: inetOrgPerson\n"
                               "cn: {{.Username}}\nsn: {{.Username}}\n"
                               "userPassword: {{.Password}}\n"},
         {"deletion_ldif",
          "dn: cn={{.Username}}," + base + "\nchangetype: delete\n"},
         {"username_template", "libvault_{{random 8}}"},
         {"default_ttl", "10m"}}));
  }

  // Creates a person, deleted when its lease is revoked with the mount.
  LdapUser createUser() {
    auto data = parse(ldap_.generateCredentials(Vault::Path{"people"}))["data"];
    return {data["username"], data["password"]};
  }

  Vault::OpenLDAP &engine() { return ldap_; }

private:
  TestMount mount_;
  Vault::OpenLDAP ldap_;
};

Vault::Config plainConfig() {
  return Vault::ConfigBuilder()
      .withHost(Vault::Host{"localhost"})
      .withTlsEnabled(false)
      .build();
}
} // namespace

TEST_CASE("LDAP auth logs in a directory user") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Directory directory(vaultClient);
  const LdapUser user = directory.createUser();

  TestAuthMount mount(vaultClient, "libvault-ldap-login", "ldap");
  Vault::Ldap ldap(vaultClient, mount.path());
  REQUIRE(ldap.configure({{"url", url},
                          {"binddn", admin},
                          {"bindpass", adminPassword},
                          {"userdn", base},
                          {"userattr", "cn"},
                          {"token_policies", "default"}}));

  auto login =
      parse(ldap.login(Vault::Path{user.name}, {{"password", user.password}}));
  REQUIRE_FALSE(login["auth"]["client_token"].get<std::string>().empty());
  REQUIRE_FALSE(
      ldap.login(Vault::Path{user.name}, {{"password", "not-the-password"}}));

  Vault::LdapStrategy strategy(user.name, user.password, mount.path());
  Vault::Config config = plainConfig();
  Vault::Client client(config, strategy);
  REQUIRE(client.is_authenticated());
}

TEST_CASE("LDAP auth rotates its bind password") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Directory directory(vaultClient);
  const LdapUser bind = directory.createUser();

  // Bind as a user of its own: the directory lets a user change its own
  // password, and rotating the admin's would break every other test.
  TestAuthMount mount(vaultClient, "libvault-ldap-rotate", "ldap");
  Vault::Ldap ldap(vaultClient, mount.path());
  REQUIRE(ldap.configure({{"url", url},
                          {"binddn", bind.dn()},
                          {"bindpass", bind.password},
                          {"userdn", base},
                          {"userattr", "cn"}}));
  REQUIRE(ldap.rotateRoot());
}

TEST_CASE("OpenLDAP static roles manage an existing user's password") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Directory directory(vaultClient);
  Vault::OpenLDAP &ldap = directory.engine();
  const LdapUser user = directory.createUser();
  const Vault::Path role{"static"};

  REQUIRE(ldap.createStaticRole(
      role,
      {{"username", user.name}, {"dn", user.dn()}, {"rotation_period", "1h"}}));
  REQUIRE(ldap.updateStaticRole(
      role,
      {{"username", user.name}, {"dn", user.dn()}, {"rotation_period", "2h"}}));
  REQUIRE(parse(ldap.readStaticRole(role))["data"]["rotation_period"] == 7200);
  REQUIRE(keys(ldap.listStaticRoles()) == std::vector<std::string>{"static"});

  const std::string first =
      parse(ldap.getStaticRolePassword(role))["data"]["password"];
  REQUIRE(first != user.password);
  REQUIRE(ldap.rotateStaticRolePassword(role));
  const std::string second =
      parse(ldap.getStaticRolePassword(role))["data"]["password"];
  REQUIRE(second != first);

  // The rotated password is the one the directory accepts.
  TestAuthMount mount(vaultClient, "libvault-ldap-static", "ldap");
  Vault::Ldap auth(vaultClient, mount.path());
  REQUIRE(auth.configure({{"url", url},
                          {"binddn", admin},
                          {"bindpass", adminPassword},
                          {"userdn", base},
                          {"userattr", "cn"}}));
  REQUIRE(auth.login(Vault::Path{user.name}, {{"password", second}}));

  REQUIRE(ldap.deleteStaticRole(role));
}

TEST_CASE("OpenLDAP library sets check accounts out and in") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Directory directory(vaultClient);
  Vault::OpenLDAP &ldap = directory.engine();
  const LdapUser account = directory.createUser();
  const Vault::Path set{"libvault"};

  REQUIRE(ldap.createLibrarySet(
      set, {{"service_account_names", std::vector<std::string>{account.name}},
            {"ttl", "10m"}}));
  REQUIRE(ldap.updateLibrarySet(
      set, {{"service_account_names", std::vector<std::string>{account.name}},
            {"ttl", "20m"}}));
  REQUIRE(parse(ldap.readLibrarySet(set))["data"]["ttl"] == 1200);
  REQUIRE(keys(ldap.listLibrarySets()) == std::vector<std::string>{"libvault"});

  auto checkedOut = parse(ldap.checkOut(set, {}))["data"];
  REQUIRE(checkedOut["service_account_name"] == account.name);
  REQUIRE(parse(ldap.readLibrarySetStatus(
              set))["data"][account.name]["available"] == false);
  REQUIRE(ldap.checkIn(set, {{"service_account_names",
                              std::vector<std::string>{account.name}}}));

  REQUIRE(ldap.checkOut(set, {}));
  REQUIRE(ldap.manageCheckIn(set, {{"service_account_names",
                                    std::vector<std::string>{account.name}}}));
  REQUIRE(parse(ldap.readLibrarySetStatus(
              set))["data"][account.name]["available"] == true);

  REQUIRE(ldap.deleteLibrarySet(set));
}

TEST_CASE("OpenLDAP rotates its bind password") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Directory directory(vaultClient);
  const LdapUser bind = directory.createUser();

  // As with LDAP auth, rotate a user's own password, not the admin's.
  TestMount mount(vaultClient, "libvault-openldap-rotate", "openldap");
  Vault::OpenLDAP ldap(vaultClient, mount.mount());
  REQUIRE(ldap.configure(
      {{"binddn", bind.dn()}, {"bindpass", bind.password}, {"url", url}}));
  REQUIRE(ldap.rotateRootPassword());
}
