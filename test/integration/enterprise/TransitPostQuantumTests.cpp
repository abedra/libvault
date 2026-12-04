// Post-quantum signing in the Transit engine needs Vault Enterprise. These
// tests are only built with LIBVAULT_BUILD_ENTERPRISE_TESTS=ON, and run
// against the "vault-enterprise" service in docker/docker-compose.yml, which
// starts only with `--profile enterprise` and a VAULT_LICENSE.

#include <catch2/catch_test_macros.hpp>
#include <string>
#include <utility>

#include "../TestHelpers.h"
#include "VaultClient.h"
#include "json.hpp"

namespace {
Vault::Client enterpriseLogin() {
  Vault::Config config =
      Vault::ConfigBuilder()
          .withHost(
              Vault::Host{getOrDefault("VAULT_ENTERPRISE_HOST", "localhost")})
          .withPort(Vault::Port{getOrDefault("VAULT_ENTERPRISE_PORT", "8210")})
          .withTlsEnabled(false)
          .build();
  Vault::Token token{
      getOrDefault("VAULT_ENTERPRISE_TOKEN", "vault-plaintext-root-token")};

  return Vault::Client{
      config, Vault::TokenStrategy{token},
      [](const std::string &err) { std::cout << err << std::endl; },
      responseErrorCallback};
}

// Creates the key, signs with it without a hash algorithm in the path, and
// checks that the signature verifies, and does not verify other input.
void signAndVerify(Vault::Transit &transit, const Vault::Path &key,
                   const Vault::Parameters &keyParameters) {
  REQUIRE(transit.createKey(key, keyParameters));

  Vault::Parameters input{{"input", "aGVsbG8gd29ybGQ="}};
  auto signed_ = transit.sign(key, input);
  REQUIRE(signed_);
  auto signature = nlohmann::json::parse(signed_.value())["data"]["signature"]
                       .get<std::string>();
  REQUIRE(signature.rfind("vault:v1:", 0) == 0);

  auto valid = transit.verify(
      key, {{"input", "aGVsbG8gd29ybGQ="}, {"signature", signature}});
  REQUIRE(valid);
  REQUIRE(nlohmann::json::parse(valid.value())["data"]["valid"] == true);

  auto tampered = transit.verify(
      key, {{"input", "Z29vZGJ5ZSB3b3JsZA=="}, {"signature", signature}});
  REQUIRE(tampered);
  REQUIRE(nlohmann::json::parse(tampered.value())["data"]["valid"] == false);
}
} // namespace

TEST_CASE("Enterprise: Transit post-quantum signatures") {
  auto client = enterpriseLogin();
  // Transit always uses the "transit" mount. Recreate it for a clean slate:
  // this runs on the Enterprise instance, not the main dev Vault.
  Vault::SecretMount mount{"transit"};
  Vault::Sys::Mounts mounts{client};
  mounts.disable(mount);
  REQUIRE(mounts.enable(mount, {{"type", "transit"}}, {}, {}));
  Vault::Transit transit{client};

  SECTION("ML-DSA") {
    signAndVerify(transit, Vault::Path{"ml-dsa"},
                  {{"type", "ml-dsa"}, {"parameter_set", "65"}});
  }

  SECTION("SLH-DSA") {
    signAndVerify(
        transit, Vault::Path{"slh-dsa"},
        {{"type", "slh-dsa"}, {"parameter_set", "slh-dsa-sha2-128f"}});
  }

  SECTION("Hybrid ML-DSA and ECDSA") {
    signAndVerify(transit, Vault::Path{"hybrid"},
                  {{"type", "hybrid"},
                   {"parameter_set", "65"},
                   {"hybrid_key_type_pqc", "ml-dsa"},
                   {"hybrid_key_type_ec", "ecdsa-p256"}});
  }
}
