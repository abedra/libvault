#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>

#include "json.hpp"

#include "TestHelpers.h"
#include "VaultClient.h"

// The TLS settings of the HTTP client, against the vault-tls service from
// docker/docker-compose.yml. It listens on port 8220 with a certificate from
// a CA it made itself; script/bootstrap copies that CA to VAULT_TLS_CA.

using TestHelpers::parse;
using TestHelpers::TestAuthMount;
using TestHelpers::TestMount;

namespace {
const Vault::Port tlsPort{"8220"};

std::filesystem::path caBundle() {
  return getOrDefault("VAULT_TLS_CA", "build/vault-tls-ca.pem");
}

Vault::ConfigBuilder tlsConfig() {
  Vault::ConfigBuilder builder;
  builder.withHost(Vault::Host{"localhost"})
      .withPort(tlsPort)
      .withTlsEnabled(true)
      .withDebug(false);
  return builder;
}

Vault::Client rootClient(Vault::Config &config) {
  Vault::TokenStrategy strategy{
      Vault::Token{getOrDefault("VAULT_ROOT_TOKEN", "")}};
  return Vault::Client{config, std::move(strategy),
                       [](const std::string &err) { std::cout << err << "\n"; },
                       responseErrorCallback};
}

// Writes text to a file in the system's temporary directory.
std::filesystem::path writeTemporary(const std::string &name,
                                     const std::string &contents) {
  auto path = std::filesystem::temp_directory_path() / name;
  std::ofstream(path) << contents;
  return path;
}
} // namespace

TEST_CASE("TLS verifies Vault's certificate against a CA bundle") {
  REQUIRE(std::filesystem::exists(caBundle()));

  SECTION("with the CA bundle") {
    Vault::Config config = tlsConfig().withCaBundle(caBundle()).build();
    Vault::Client client = rootClient(config);
    REQUIRE(client.is_authenticated());
    REQUIRE(parse(Vault::Sys(client).health())["initialized"] == true);
    REQUIRE(parse(Vault::Sys::Mounts(client).list())["data"].contains("sys/"));
  }

  SECTION("without it, the self-made CA is not trusted") {
    Vault::Config config = tlsConfig().build();
    REQUIRE_FALSE(Vault::Sys(rootClient(config)).health());
  }

  SECTION("with verification turned off") {
    Vault::Config config = tlsConfig().withTlsVerification(false).build();
    REQUIRE(Vault::Sys(rootClient(config)).health());
  }
}

TEST_CASE("TLS key exchange groups") {
  SECTION("Vault offers the post-quantum hybrid") {
    Vault::Config config =
        tlsConfig()
            .withCaBundle(caBundle())
            .withTlsKeyExchangeGroups(Vault::TlsKeyExchangeGroups::POST_QUANTUM)
            .build();
    REQUIRE(Vault::Sys(rootClient(config)).health());
  }

  SECTION("a classical group") {
    Vault::Config config = tlsConfig()
                               .withCaBundle(caBundle())
                               .withTlsKeyExchangeGroups("X25519")
                               .build();
    REQUIRE(Vault::Sys(rootClient(config)).health());
  }

  SECTION("a group the TLS library does not know") {
    Vault::Config config = tlsConfig()
                               .withCaBundle(caBundle())
                               .withTlsKeyExchangeGroups("libvault")
                               .build();
    REQUIRE_FALSE(Vault::Sys(rootClient(config)).health());
  }
}

TEST_CASE("Timeouts and transfer limits") {
  SECTION("set on a working connection") {
    Vault::Config config = tlsConfig()
                               .withCaBundle(caBundle())
                               .withConnectTimeout(Vault::Timeout{2})
                               .withRequestTimeout(Vault::Timeout{5})
                               .withLowSpeedTimeout(Vault::Timeout{5})
                               .withLowSpeedLimit(Vault::Threshold{1})
                               .build();
    REQUIRE(Vault::Sys(rootClient(config)).health());
  }

  SECTION("a request longer than the request timeout is cut off") {
    // A CPU profile runs for 30 seconds before Vault answers.
    Vault::Config config = tlsConfig()
                               .withCaBundle(caBundle())
                               .withRequestTimeout(Vault::Timeout{1})
                               .build();
    REQUIRE_FALSE(Vault::Sys::Pprof(rootClient(config)).profile());
  }
}

TEST_CASE("TlsStrategy logs in with a client certificate") {
  Vault::Config config = tlsConfig().withCaBundle(caBundle()).build();
  Vault::Client root = rootClient(config);

  // A CA on the TLS server issues the client certificate; cert auth trusts
  // certificates that CA signs.
  TestMount pkiMount(root, "libvault-client-ca", "pki");
  Vault::Pki pki(root, pkiMount.mount());
  const std::string ca = parse(pki.generateRootIssuer(
      Vault::Path{"internal"}, {{"common_name", "clients.libvault.test"},
                                {"ttl", "1h"}}))["data"]["certificate"];
  REQUIRE(pki.createRole(
      Vault::Path{"client"},
      {{"allow_any_name", "true"}, {"client_flag", "true"}, {"ttl", "10m"}}));
  auto issued = parse(
      pki.issue(Vault::Path{"client"}, {{"common_name", "libvault"}}))["data"];
  const auto certificate = writeTemporary(
      "libvault-client.pem", issued["certificate"].get<std::string>());
  const auto key = writeTemporary("libvault-client-key.pem",
                                  issued["private_key"].get<std::string>());

  TestAuthMount mount(root, "libvault-cert-login", "cert");
  Vault::Tls tls(root, mount.path());
  REQUIRE(tls.createRole(Vault::Path{"libvault"},
                         {{"certificate", ca}, {"token_policies", "default"}}));

  Vault::TlsStrategy strategy(Vault::Certificate{certificate.string()},
                              Vault::Certificate{key.string()}, mount.path());
  Vault::Client client(config, strategy);
  REQUIRE(client.is_authenticated());
  REQUIRE(parse(Vault::Tokens(client).lookupTokenSelf())["data"]["policies"]
              .size() == 1);

  // Without a client certificate there is nothing to log in with.
  REQUIRE_FALSE(tls.login({{"name", "libvault"}}));

  std::filesystem::remove(certificate);
  std::filesystem::remove(key);
}
