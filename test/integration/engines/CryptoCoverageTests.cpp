#include <catch2/catch_test_macros.hpp>
#include <optional>
#include <string>
#include <vector>

#include "json.hpp"

#include "../TestHelpers.h"
#include "VaultClient.h"

// Transit, PKI, SSH and KV endpoints that the earlier tests did not reach,
// and the wrapped secret ID login.

using TestHelpers::parse;
using TestHelpers::TestMount;

namespace {
std::vector<std::string> keys(const std::optional<std::string> &response) {
  return parse(response)["data"]["keys"];
}
} // namespace

TEST_CASE("Transit key lifecycle") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-transit-keys", "transit");
  Vault::Transit transit(vaultClient, mount.mount());
  const Vault::Path key{"libvault"};
  const std::string plaintext = Vault::Base64::encode("libvault");

  REQUIRE(transit.createKey(
      key, {{"exportable", "true"}, {"allow_plaintext_backup", "true"}}));
  REQUIRE(keys(transit.listKeys()) == std::vector<std::string>{"libvault"});

  const std::string ciphertext = parse(
      transit.encrypt(key, {{"plaintext", plaintext}}))["data"]["ciphertext"];
  REQUIRE(transit.rotateKey(key));
  REQUIRE(transit.rotateKey(key, {}));
  REQUIRE(parse(transit.readKey(key))["data"]["latest_version"] == 3);
  const std::string rewrapped = parse(
      transit.rewrap(key, {{"ciphertext", ciphertext}}))["data"]["ciphertext"];
  REQUIRE(rewrapped.rfind("vault:v3:", 0) == 0);

  REQUIRE(parse(transit.exportKey(Vault::KeyTypes::ENCRYPTION_KEY, key,
                                  Vault::Path{"latest"}))["data"]["keys"]
              .contains("3"));
  REQUIRE(parse(transit.hmac(key, {{"input", plaintext}}))["data"]["hmac"]
              .get<std::string>()
              .rfind("vault:v3:", 0) == 0);

  // Trimming needs the oldest versions out of use first.
  REQUIRE(transit.updateKeyConfiguration(
      key, {{"min_decryption_version", 3}, {"min_encryption_version", 3}}));
  REQUIRE(transit.trim(key, {{"min_available_version", 3}}));
  REQUIRE(parse(transit.readKey(key))["data"]["min_available_version"] == 3);

  // A backup restores under its own name, or under a new one.
  const std::string backup = parse(transit.backup(key))["data"]["backup"];
  REQUIRE(transit.updateKeyConfiguration(key, {{"deletion_allowed", "true"}}));
  REQUIRE(transit.deleteKey(key));
  REQUIRE(transit.restore({{"backup", backup}}));
  REQUIRE(transit.restore(Vault::Path{"libvault-copy"}, {{"backup", backup}}));
  REQUIRE(transit.decrypt(Vault::Path{"libvault-copy"},
                          {{"ciphertext", rewrapped}}) == "libvault");
}

TEST_CASE("Transit signatures, configuration and certificates") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-transit-sign", "transit");
  TestMount pkiMount(vaultClient, "libvault-transit-pki", "pki");
  Vault::Transit transit(vaultClient, mount.mount());
  Vault::Pki pki(vaultClient, pkiMount.mount());
  const Vault::Path key{"libvault"};
  const std::string input = Vault::Base64::encode("libvault");

  REQUIRE(transit.createKey(key, {{"type", "ecdsa-p256"}}));
  const std::string signature =
      parse(transit.sign(key, Vault::Algorithms::SHA2_256,
                         {{"input", input}}))["data"]["signature"];
  REQUIRE(parse(transit.verify(
              key, Vault::Algorithms::SHA2_256,
              {{"input", input}, {"signature", signature}}))["data"]["valid"] ==
          true);
  REQUIRE(parse(transit.verify(
              key, {{"input", input},
                    {"signature", signature},
                    {"hash_algorithm", "sha2-256"}}))["data"]["valid"] == true);

  REQUIRE(transit.configureCache({{"size", 500}}));
  REQUIRE(parse(transit.readCacheConfiguration())["data"]["size"] == 500);
  REQUIRE(transit.configureKeys({{"disable_upsert", "true"}}));
  REQUIRE(parse(transit.readKeysConfiguration())["data"]["disable_upsert"] ==
          true);
  REQUIRE(transit.configureKeys({{"disable_upsert", "false"}}));

  // Sign the key's CSR with a PKI root, then attach the certificate.
  REQUIRE(pki.generateRootIssuer(Vault::Path{"internal"},
                                 {{"common_name", "libvault.test"}}));
  const std::string csr = parse(transit.generateCsr(key, {}))["data"]["csr"];
  const std::string certificate = parse(
      pki.signVerbatim({{"csr", csr}, {"ttl", "1h"}}))["data"]["certificate"];
  REQUIRE(transit.setCertificate(key, {{"certificate_chain", certificate}}));
  REQUIRE(parse(transit.readKey(key))["data"]["keys"]["1"].contains(
      "certificate_chain"));
}

TEST_CASE("Transit bring-your-own-key export and import") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-transit-byok", "transit");
  Vault::Transit transit(vaultClient, mount.mount());
  const Vault::Path wrapping{"wrapping"};
  const Vault::Path source{"source"};
  const Vault::Path copy{"copy"};

  // Export the source key wrapped for this mount's own import key, so that
  // it can be imported back.
  const std::string publicKey =
      parse(transit.readWrappingKey())["data"]["public_key"];
  REQUIRE(transit.importKey(wrapping,
                            {{"type", "rsa-4096"}, {"public_key", publicKey}}));
  REQUIRE(transit.createKey(source, {{"exportable", "true"}}));
  REQUIRE(transit.rotateKey(source));

  auto exported = parse(transit.byokExport(wrapping, source))["data"]["keys"];
  REQUIRE(exported.size() == 2);
  REQUIRE(
      transit.importKey(copy, {{"ciphertext", exported["1"].get<std::string>()},
                               {"type", "aes256-gcm96"}}));
  const std::string version2 = parse(transit.byokExport(
      wrapping, source, Vault::Path{"2"}))["data"]["keys"]["2"];
  REQUIRE(transit.importKeyVersion(copy, {{"ciphertext", version2}}));

  const std::string plaintext = Vault::Base64::encode("libvault");
  const std::string ciphertext = parse(transit.encrypt(
      source, {{"plaintext", plaintext}}))["data"]["ciphertext"];
  REQUIRE(transit.decrypt(copy, {{"ciphertext", ciphertext}}) == "libvault");
}

TEST_CASE("Pki certificates, revocation and CRLs") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-pki-certs", "pki");
  Vault::Pki pki(vaultClient, mount.mount());
  const Vault::Path role{"libvault"};

  REQUIRE(pki.generateRoot(Vault::RootCertificateTypes::INTERNAL,
                           {{"common_name", "libvault.test"}}));
  REQUIRE(pki.readCACertificate()->find("BEGIN CERTIFICATE") !=
          std::string::npos);
  REQUIRE(pki.readCACertificateChain());
  REQUIRE_FALSE(pki.readCACertificateDer()->empty());
  REQUIRE(parse(pki.readCACertificateJson())["data"].contains("certificate"));
  REQUIRE(
      parse(pki.readCACertificateChainJson())["data"].contains("certificate"));
  REQUIRE(pki.setUrls({{"issuing_certificates",
                        std::vector<std::string>{"http://127.0.0.1/ca"}}}));
  REQUIRE(parse(pki.readURLs())["data"]["issuing_certificates"][0] ==
          "http://127.0.0.1/ca");

  REQUIRE(pki.createRole(role, {{"allow_any_name", "true"}}));
  REQUIRE(pki.updateRole(role, {{"allow_any_name", "true"}, {"ttl", "1h"}}));
  REQUIRE(pki.patchRole(role, {{"max_ttl", "2h"}}));
  REQUIRE(parse(pki.readRole(role))["data"]["max_ttl"] == 7200);
  REQUIRE(keys(pki.listRoles()) == std::vector<std::string>{"libvault"});

  // A CSR from a new intermediate, signed in each of the ways Vault offers.
  const std::string csr = parse(pki.generateIntermediateIssuer(
      Vault::Path{"internal"},
      {{"common_name", "intermediate.libvault.test"}}))["data"]["csr"];
  REQUIRE(pki.sign(role, {{"csr", csr}, {"common_name", "a.libvault.test"}}));
  REQUIRE(pki.signVerbatim(role, {{"csr", csr}}));
  REQUIRE(pki.signVerbatim({{"csr", csr}, {"ttl", "1h"}}));
  REQUIRE(pki.signIntermediate(
      {{"csr", csr}, {"use_csr_values", "true"}, {"ttl", "1h"}}));
  REQUIRE(
      pki.signWithIssuer(Vault::Path{"default"}, role,
                         {{"csr", csr}, {"common_name", "b.libvault.test"}}));
  REQUIRE(pki.signVerbatimWithIssuer(Vault::Path{"default"},
                                     {{"csr", csr}, {"ttl", "1h"}}));
  REQUIRE(
      pki.signVerbatimWithIssuer(Vault::Path{"default"}, role, {{"csr", csr}}));
  REQUIRE(pki.signIntermediateWithIssuer(
      Vault::Path{"default"},
      {{"csr", csr}, {"use_csr_values", "true"}, {"ttl", "1h"}}));
  REQUIRE(pki.issueWithIssuer(Vault::Path{"default"}, role,
                              {{"common_name", "c.libvault.test"}}));

  auto issued =
      parse(pki.issue(role, {{"common_name", "d.libvault.test"}}))["data"];
  const Vault::Path serial{issued["serial_number"].get<std::string>()};
  REQUIRE(pki.readCertificatePem(serial)->find("BEGIN CERTIFICATE") !=
          std::string::npos);
  REQUIRE_FALSE(pki.readCertificateDer(serial)->empty());
  REQUIRE(pki.revokeWithKey(
      {{"serial_number", serial.value()},
       {"private_key", issued["private_key"].get<std::string>()}}));
  REQUIRE(keys(pki.listRevoked()).size() == 1);

  REQUIRE_FALSE(pki.readCRL()->empty());
  REQUIRE_FALSE(pki.readCrlDer()->empty());
  REQUIRE(pki.readCrlJson());

  // Delta CRLs need automatic rebuilding.
  REQUIRE(pki.setCrlConfiguration(
      {{"auto_rebuild", "true"}, {"enable_delta", "true"}}));
  REQUIRE(pki.rotateDeltaCrl());
  REQUIRE(pki.readDeltaCrlPem());
  REQUIRE(pki.readDeltaCrlDer());
  REQUIRE(pki.readDeltaCrlJson());
  REQUIRE(pki.readIssuerCrl(Vault::Path{"default"}));
  REQUIRE(pki.readIssuerCrlDer(Vault::Path{"default"}));
  REQUIRE(pki.readIssuerDeltaCrl(Vault::Path{"default"}));
  REQUIRE(pki.readIssuerDeltaCrlDer(Vault::Path{"default"}));
  REQUIRE(pki.readIssuerDeltaCrlPem(Vault::Path{"default"}));

  REQUIRE(pki.tidy({{"tidy_cert_store", "true"}}));
  REQUIRE(parse(pki.tidyStatus())["data"].contains("state"));
  REQUIRE(pki.cancelTidy());

  REQUIRE(pki.deleteRole(role));
}

TEST_CASE("Pki issuers and keys") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-pki-issuers", "pki");
  Vault::Pki pki(vaultClient, mount.mount());

  auto root = parse(pki.generateRootIssuer(
      Vault::Path{"internal"},
      {{"common_name", "libvault.test"}, {"issuer_name", "first"}}))["data"];
  const std::string certificate = root["certificate"];
  REQUIRE(pki.updateIssuer(
      Vault::Path{"first"},
      {{"issuer_name", "first"}, {"leaf_not_after_behavior", "truncate"}}));
  REQUIRE(parse(pki.readIssuerJson(Vault::Path{"first"}))["data"].contains(
      "certificate"));
  REQUIRE_FALSE(pki.readIssuerDer(Vault::Path{"first"})->empty());
  REQUIRE(pki.resignCrls(
      Vault::Path{"first"},
      {{"crl_number", 1},
       {"next_update", "1h"},
       {"format", "pem"},
       {"crls", std::vector<std::string>{
                    pki.readIssuerCrlPem(Vault::Path{"first"}).value()}}}));

  // A second root becomes the default through a rotation.
  REQUIRE(
      pki.rotateRoot(Vault::Path{"internal"}, {{"common_name", "libvault.test"},
                                               {"issuer_name", "second"}}));
  REQUIRE(pki.replaceRoot({{"default", "second"}}));
  REQUIRE(parse(pki.readIssuersConfiguration())["data"]["default"] !=
          root["issuer_id"]);
  REQUIRE(pki.configureIssuers({{"default", "first"}}));

  // The second root's certificate imported again is recognised.
  REQUIRE(pki.importIssuerCertificate({{"pem_bundle", certificate}}));
  REQUIRE(pki.importIssuerBundle({{"pem_bundle", certificate}}));
  REQUIRE(pki.revokeIssuer(Vault::Path{"second"}));
  REQUIRE(pki.deleteIssuer(Vault::Path{"second"}));

  // Keys.
  auto exported = parse(
      pki.generateKey(Vault::Path{"exported"},
                      {{"key_type", "ec"}, {"key_name", "exported"}}))["data"];
  REQUIRE(pki.generateKey(Vault::Path{"internal"}, {{"key_name", "internal"}}));
  REQUIRE(pki.updateKey(Vault::Path{"internal"}, {{"key_name", "renamed"}}));
  REQUIRE(parse(pki.readKey(Vault::Path{"renamed"}))["data"]["key_name"] ==
          "renamed");
  REQUIRE(keys(pki.listKeys()).size() >= 3);
  REQUIRE(pki.deleteKey(Vault::Path{"renamed"}));
  REQUIRE(pki.deleteKey(Vault::Path{"exported"}));
  REQUIRE(
      pki.importKey({{"pem_bundle", exported["private_key"].get<std::string>()},
                     {"key_name", "imported"}}));
  REQUIRE(pki.configureKeys({{"default", "imported"}}));
  REQUIRE(parse(pki.readKeysConfiguration())["data"].contains("default"));

  REQUIRE(pki.deleteRoot());
}

TEST_CASE("Pki cluster, tidy and ACME configuration") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-pki-config", "pki");
  Vault::Pki pki(vaultClient, mount.mount());

  REQUIRE(pki.configureCluster({{"path", "http://127.0.0.1:8200/v1/pki"}}));
  REQUIRE(parse(pki.readClusterConfiguration())["data"]["path"] ==
          "http://127.0.0.1:8200/v1/pki");
  REQUIRE(pki.configureAutoTidy(
      {{"enabled", "true"}, {"tidy_cert_store", "true"}}));
  REQUIRE(parse(pki.readAutoTidyConfiguration())["data"]["enabled"] == true);
  REQUIRE(pki.configureAcme({{"enabled", "true"}}));
  REQUIRE(parse(pki.readAcmeConfiguration())["data"]["enabled"] == true);

  auto eab = parse(pki.createEabToken())["data"];
  REQUIRE(keys(pki.listEabTokens()).size() == 1);
  REQUIRE(pki.deleteEabToken(Vault::Path{eab["id"].get<std::string>()}));
  REQUIRE_FALSE(pki.listAcmeAccounts());
}

TEST_CASE("SSH one-time passwords, zero-address roles and signing") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-ssh-otp", "ssh");
  Vault::SSH ssh(vaultClient, mount.mount());
  const Vault::Path otp{"otp"};
  const Vault::Path ca{"ca"};

  REQUIRE(ssh.createRole(otp, {{"key_type", "otp"},
                               {"default_user", "libvault"},
                               {"cidr_list", "127.0.0.0/8"}}));
  REQUIRE(keys(ssh.listRoles()) == std::vector<std::string>{"otp"});
  REQUIRE(parse(ssh.listRolesByIp({{"ip", "127.0.0.1"}}))["data"]["roles"][0] ==
          "otp");
  const std::string key =
      parse(ssh.generateCredentials(otp, {{"ip", "127.0.0.1"}}))["data"]["key"];
  REQUIRE(parse(ssh.verifyOtp({{"otp", key}}))["data"]["username"] ==
          "libvault");

  REQUIRE(ssh.configureZeroAddressRoles(
      {{"roles", std::vector<std::string>{"otp"}}}));
  REQUIRE(parse(ssh.listZeroAddressRoles())["data"]["roles"][0] == "otp");
  REQUIRE(ssh.deleteZeroAddressRole());

  // Sign the CA's own public key: any SSH public key will do.
  REQUIRE(ssh.configureCA({{"generate_signing_key", "true"}}));
  REQUIRE(ssh.createRole(ca, {{"key_type", "ca"},
                              {"allow_user_certificates", "true"},
                              {"allowed_users", "*"},
                              {"default_user", "libvault"}}));
  const std::string publicKey = ssh.readPublicKey().value();
  REQUIRE(parse(ssh.signKey(ca, {{"public_key", publicKey}}))["data"].contains(
      "signed_key"));
  REQUIRE(ssh.deleteCA());
  REQUIRE_FALSE(ssh.readPublicKey());
}

TEST_CASE("KeyValue destroy and a custom mount") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-kv-destroy", "kv", {{"version", "2"}});
  Vault::KeyValue kv(vaultClient, mount.mount());
  const Vault::Path path{"secret"};

  REQUIRE(kv.create(path, {{"a", "1"}}));
  REQUIRE(kv.create(path, {{"a", "2"}}));
  REQUIRE(kv.destroy(path, {1}));
  auto versions = parse(kv.readMetadata(path))["data"]["versions"];
  REQUIRE(versions["1"]["destroyed"] == true);
  REQUIRE(versions["2"]["destroyed"] == false);
}

TEST_CASE("WrappedSecretAppRoleStrategy logs in with a wrapped secret ID") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::AppRole appRole(vaultClient);
  const Vault::Path role{"libvault-wrapped"};

  REQUIRE(appRole.create(role, {{"token_ttl", "5m"}}));
  const std::string roleId = parse(appRole.getRoleId(role))["data"]["role_id"];
  const std::string secretId =
      parse(appRole.generateSecretId(role, {}))["data"]["secret_id"];
  const std::string wrapped =
      parse(Vault::Sys(vaultClient)
                .wrap({{"secret_id", secretId}},
                      Vault::TTL{300}))["wrap_info"]["token"];

  Vault::WrappedSecretAppRoleStrategy strategy(Vault::RoleId{roleId},
                                               Vault::Token{wrapped});
  Vault::Config config = Vault::ConfigBuilder()
                             .withTlsEnabled(false)
                             .withHost(Vault::Host{"localhost"})
                             .build();
  Vault::Client client(config, strategy);
  REQUIRE(client.is_authenticated());

  REQUIRE(appRole.del(role));
}
