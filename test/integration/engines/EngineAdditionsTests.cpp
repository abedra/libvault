#include <catch2/catch_test_macros.hpp>
#include <optional>
#include <string>

#include "json.hpp"

#include "../TestHelpers.h"
#include "VaultClient.h"

// Secrets engine endpoints the open-source dev server supports without an
// external service. Engines are mounted at a path of their own for the test
// and unmounted after it.

namespace {
nlohmann::json parse(const std::optional<std::string> &response) {
  REQUIRE(response);
  return nlohmann::json::parse(response.value());
}

// Mounts a secrets engine for the life of a test.
class TestMount {
public:
  TestMount(const Vault::Client &client, std::string path,
            const std::string &type, const Vault::Parameters &options = {})
      : mounts_(client), mount_(std::move(path)) {
    mounts_.disable(mount_);
    REQUIRE(mounts_.enable(mount_, {{"type", type}}, options, {}));
  }
  ~TestMount() { mounts_.disable(mount_); }
  TestMount(const TestMount &) = delete;
  TestMount &operator=(const TestMount &) = delete;

  [[nodiscard]] const Vault::SecretMount &mount() const { return mount_; }

private:
  Vault::Sys::Mounts mounts_;
  Vault::SecretMount mount_;
};
} // namespace

TEST_CASE("Pki issuers, keys and configuration") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-pki", "pki");
  Vault::Pki pki(vaultClient, mount.mount());
  const Vault::Path type{"internal"};
  const Vault::Path issuer{"default"};

  auto root = parse(pki.generateRootIssuer(
      type, {{"common_name", "libvault.test"}, {"issuer_name", "root"}}));
  REQUIRE_FALSE(root["data"]["issuer_id"].get<std::string>().empty());

  REQUIRE(parse(pki.listIssuers())["data"]["keys"].size() == 1);
  REQUIRE(parse(pki.readIssuer(issuer))["data"]["issuer_name"] == "root");
  REQUIRE(parse(pki.patchIssuer(
              issuer, {{"issuer_name", "renamed"}}))["data"]["issuer_name"] ==
          "renamed");
  REQUIRE(pki.readIssuerPem(issuer)->find("BEGIN CERTIFICATE") !=
          std::string::npos);
  REQUIRE(pki.readIssuerCrlPem(issuer)->find("BEGIN X509 CRL") !=
          std::string::npos);
  REQUIRE(parse(pki.listKeys())["data"]["keys"].size() == 1);
  REQUIRE(parse(pki.readKey(issuer))["data"].contains("key_type"));

  REQUIRE(pki.readClusterConfiguration());
  REQUIRE(parse(pki.readIssuersConfiguration())["data"].contains("default"));
  REQUIRE(pki.configureAutoTidy({{"enabled", "false"}}));
  REQUIRE(parse(pki.readAutoTidyConfiguration())["data"]["enabled"] == false);
  REQUIRE(pki.tidyStatus());
  REQUIRE(parse(pki.readCrlJson())["data"].contains("certificate"));

  const Vault::Path role{"web"};
  REQUIRE(pki.createRole(role, {{"allow_any_name", "true"}}));
  REQUIRE(pki.patchRole(role, {{"max_ttl", "1h"}}));
  REQUIRE(parse(pki.readRole(role))["data"]["max_ttl"] == 3600);
  auto issued = parse(
      pki.issueWithIssuer(issuer, role, {{"common_name", "a.libvault.test"}}));
  const std::string serial = issued["data"]["serial_number"];
  REQUIRE(
      pki.readCertificatePem(Vault::Path{serial})->find("BEGIN CERTIFICATE") !=
      std::string::npos);
}

TEST_CASE("Transit additions") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-transit", "transit");
  Vault::Transit transit(vaultClient, mount.mount());
  const Vault::Path key{"k"};

  REQUIRE(transit.createKey(key, {{"type", "rsa-2048"},
                                  {"exportable", "true"},
                                  {"allow_plaintext_backup", "true"}}));
  REQUIRE(parse(transit.readKeysConfiguration())["data"].contains(
      "disable_upsert"));
  REQUIRE(transit.configureKeys({{"disable_upsert", "false"}}));
  REQUIRE(parse(transit.readWrappingKey())["data"].contains("public_key"));
  REQUIRE(parse(transit.hash({{"input", "aGVsbG8="}}))["data"].contains("sum"));
  REQUIRE(parse(transit.generateRandomBytes(Vault::Path{"platform"},
                                            {{"bytes", 16}}))["data"]
              .contains("random_bytes"));
  REQUIRE(
      parse(transit.generateCsr(key, {{"csr", ""}}))["data"].contains("csr"));
  REQUIRE(transit.rotateKey(key, {}));

  // Restoring without a name restores the key under its own name.
  const std::string backup =
      parse(transit.backup(key))["data"]["backup"].get<std::string>();
  REQUIRE(transit.updateKeyConfiguration(key, {{"deletion_allowed", "true"}}));
  REQUIRE(transit.deleteKey(key));
  REQUIRE(transit.restore({{"backup", backup}}));
  REQUIRE(parse(transit.readKey(key))["data"]["name"] == "k");
}

TEST_CASE("KeyValue patch and subkeys") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-kv", "kv", {{"version", "2"}});
  Vault::KeyValue kv(vaultClient, mount.mount());
  const Vault::Path path{"app"};

  REQUIRE(kv.create(path, {{"user", "a"}, {"password", "b"}}));
  REQUIRE(kv.patch(path, {{"password", "c"}}));
  auto data = parse(kv.read(path))["data"]["data"];
  REQUIRE(data["user"] == "a");
  REQUIRE(data["password"] == "c");

  auto subkeys = parse(kv.readSubkeys(path))["data"]["subkeys"];
  REQUIRE(subkeys.contains("user"));
  REQUIRE(subkeys["user"].is_null());

  REQUIRE(kv.patchMetadata(path, {{"max_versions", 3}}));
  REQUIRE(parse(kv.readMetadata(path))["data"]["max_versions"] == 3);

  REQUIRE(kv.del(path, {1}));
  REQUIRE(kv.undelete(path, {1}));
  REQUIRE(parse(kv.readConfig())["data"].contains("max_versions"));
}

TEST_CASE("SSH certificate authority and roles") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-ssh", "ssh");
  Vault::SSH ssh(vaultClient, mount.mount());
  const Vault::Path role{"user"};

  REQUIRE(ssh.configureCA({{"generate_signing_key", "true"}}));
  REQUIRE(parse(ssh.readCAConfiguration())["data"].contains("public_key"));
  REQUIRE(ssh.readPublicKey());
  REQUIRE(ssh.createRole(role, {{"key_type", "ca"},
                                {"allow_user_certificates", "true"},
                                {"allowed_users", "*"},
                                {"default_user", "libvault"}}));
  REQUIRE(parse(ssh.readRole(role))["data"]["key_type"] == "ca");
  REQUIRE(parse(ssh.issue(role, {{"key_type", "ed25519"}}))["data"].contains(
      "signed_key"));
  REQUIRE(ssh.deleteRole(role));
}

TEST_CASE("Engine configuration that needs no external service") {
  Vault::Client vaultClient = TestHelpers::Token::login();

  SECTION("nomad") {
    TestMount mount(vaultClient, "libvault-nomad", "nomad");
    Vault::Nomad nomad(vaultClient, mount.mount());
    REQUIRE(nomad.configureLease({{"ttl", 60}, {"max_ttl", 120}}));
    REQUIRE(parse(nomad.readLeaseConfiguration())["data"]["ttl"] == 60);
    REQUIRE(nomad.configureAccess(
        {{"address", "http://127.0.0.1:4646"}, {"token", "libvault"}}));
    REQUIRE(nomad.deleteAccessConfiguration());
  }

  SECTION("alicloud") {
    TestMount mount(vaultClient, "libvault-alicloud", "alicloud");
    Vault::AliCloud::Secrets alicloud(vaultClient, mount.mount());
    REQUIRE(alicloud.createConfig({{"access_key", "a"}, {"secret_key", "b"}}));
    REQUIRE(parse(alicloud.readConfig())["data"]["access_key"] == "a");
    REQUIRE(alicloud.deleteConfig());
  }

  SECTION("consul") {
    TestMount mount(vaultClient, "libvault-consul", "consul");
    Vault::Consul consul(vaultClient, mount.mount());
    REQUIRE(consul.configure(
        {{"address", "127.0.0.1:8500"}, {"token", "libvault"}}));
    REQUIRE(parse(consul.readConfiguration())["data"]["address"] ==
            "127.0.0.1:8500");
  }

  SECTION("rabbitmq") {
    Vault::RabbitMq rabbitmq(vaultClient);
    REQUIRE(rabbitmq.configureLease({{"ttl", 3600}, {"max_ttl", 7200}}));
    REQUIRE(parse(rabbitmq.readLeaseConfiguration())["data"]["ttl"] == 3600);
  }
}

TEST_CASE("Identity login MFA methods and enforcements") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Identity::Mfa mfa(vaultClient);
  const Vault::Path type{"totp"};

  auto created = parse(mfa.createMethod(type, {{"issuer", "libvault"}}));
  const Vault::Path id{created["data"]["method_id"].get<std::string>()};
  REQUIRE(parse(mfa.readMethod(type, id))["data"]["issuer"] == "libvault");
  REQUIRE(parse(mfa.readMethod(id))["data"]["type"] == "totp");
  REQUIRE(parse(mfa.listMethods(type))["data"]["keys"].size() >= 1);

  const Vault::Path enforcement{"libvault"};
  REQUIRE(mfa.createLoginEnforcement(
      enforcement,
      {{"mfa_method_ids", std::vector<std::string>{id.value()}},
       {"auth_method_types", std::vector<std::string>{"approle"}}}));
  REQUIRE(parse(mfa.readLoginEnforcement(enforcement))["data"]["name"] ==
          "libvault");
  REQUIRE(mfa.deleteLoginEnforcement(enforcement));
  REQUIRE(mfa.deleteMethod(type, id));
}

TEST_CASE("Identity OIDC provider") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Identity::OidcProvider oidc(vaultClient);
  const Vault::Path scope{"libvault"};
  const Vault::Path provider{"libvault"};

  REQUIRE(oidc.createScope(
      scope,
      {{"template", R"({"groups": {{identity.entity.groups.names}}})"}}));
  REQUIRE(parse(oidc.readScope(scope))["data"].contains("template"));
  REQUIRE(oidc.createProvider(
      provider, {{"scopes_supported", std::vector<std::string>{"libvault"}}}));
  REQUIRE(
      parse(oidc.readProviderOpenIdConfiguration(provider)).contains("issuer"));
  REQUIRE(parse(oidc.readProviderKeys(provider)).contains("keys"));
  REQUIRE(parse(oidc.listProviders())["data"]["keys"].size() >= 1);
  REQUIRE(oidc.deleteProvider(provider));
  REQUIRE(oidc.deleteScope(scope));
}

TEST_CASE("Identity entities, groups and aliases are created") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Identity::Entity entities(vaultClient);
  Vault::Identity::Group groups(vaultClient);
  const Vault::Path entityName{"libvault-entity"};
  const Vault::Path groupName{"libvault-group"};

  // create posted to identity/entity/, which Vault refuses with a 400.
  auto entity = parse(entities.create({{"name", entityName.value()}}));
  const std::string entityId = entity["data"]["id"];
  auto group =
      parse(groups.create({{"name", groupName.value()}, {"type", "external"}}));
  const std::string groupId = group["data"]["id"];

  auto auth = parse(Vault::Sys::Auth(vaultClient).list());
  const std::string accessor = auth["data"]["token/"]["accessor"];

  auto entityAlias = parse(Vault::Identity::EntityAlias(vaultClient)
                               .create({{"name", "libvault-alias"},
                                        {"canonical_id", entityId},
                                        {"mount_accessor", accessor}}));
  REQUIRE(entityAlias["data"]["canonical_id"] == entityId);
  auto groupAlias = parse(Vault::Identity::GroupAlias(vaultClient)
                              .create({{"name", "libvault-group-alias"},
                                       {"canonical_id", groupId},
                                       {"mount_accessor", accessor}}));
  REQUIRE(groupAlias["data"]["canonical_id"] == groupId);

  REQUIRE(parse(entities.readByName(entityName))["data"]["aliases"].size() ==
          1);
  REQUIRE(entities.deleteByName(entityName));
  REQUIRE(groups.deleteByName(groupName));
}
