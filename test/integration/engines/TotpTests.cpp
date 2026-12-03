#include <catch2/catch_test_macros.hpp>

#include "../TestHelpers.h"
#include "VaultClient.h"
#include <random>
#include <string>

TEST_CASE("Totp") {
  Vault::Client vaultClient = TestHelpers::AppRole::login();
  Vault::Totp totp(vaultClient);
  Vault::Path path("mykey");
  Vault::Parameters parameters(
      {{"url", "otpauth://totp/"
               "Google:test@gmail.com?secret=Y64VEVMBTSXCYIWRSHRNDZW62MPGVU2G&"
               "issuer=Google"},
       {"generate", "false"}});
  totp.create(path, parameters);

  SECTION("list") {
    auto response = totp.list();

    if (response) {
      auto keys = nlohmann::json::parse(response.value())["data"]["keys"];
      REQUIRE(keys.size() == 1);
      REQUIRE(keys.at(0) == "mykey");
    } else {
      REQUIRE(false);
    }
  }

  SECTION("read") {
    auto response = totp.read(path);

    if (response) {
      auto data = nlohmann::json::parse(response.value())["data"];
      REQUIRE(data["account_name"] == "test@gmail.com");
      REQUIRE(data["algorithm"] == "SHA1");
      REQUIRE(data["digits"] == 6);
      REQUIRE(data["issuer"] == "Google");
      REQUIRE(data["period"] == 30);
    } else {
      REQUIRE(false);
    }
  }

  SECTION("generate/validate") {
    // Vault rejects a code it has already accepted for the same key within
    // the period, so validate against a key used only by this run. Running
    // the suite twice inside 30 seconds would otherwise fail here.
    std::random_device random;
    Vault::Path fresh{"validate-" + std::to_string(random()) + "-" +
                      std::to_string(random())};
    REQUIRE(totp.create(fresh, Vault::Parameters({{"generate", "true"},
                                                  {"issuer", "libvault"},
                                                  {"account_name", "test"}})));

    auto generate = totp.generate(fresh);
    REQUIRE(generate);
    auto code = nlohmann::json::parse(generate.value())["data"]["code"];
    REQUIRE(!code.empty());

    auto validate =
        totp.validate(fresh, Vault::Parameters({{"code", std::string(code)}}));
    totp.del(fresh);

    REQUIRE(validate);
    auto valid = nlohmann::json::parse(validate.value())["data"]["valid"];
    REQUIRE(valid);
  }

  SECTION("del") {
    Vault::Path throwaway{"throwaway"};
    Vault::Parameters throwawayParameters(
        {{"url", "otpauth://totp/"
                 "Google:test@gmail.com?secret="
                 "Y64VEVMBTSXCYIWRSHRNDZW62MPGVU2G&issuer=Google"},
         {"generate", "false"}});
    totp.create(throwaway, throwawayParameters);

    auto withThrowaway = totp.list();

    if (withThrowaway) {
      auto keys = nlohmann::json::parse(withThrowaway.value())["data"]["keys"];
      REQUIRE(keys.size() == 2);
      REQUIRE(keys.at(0) == "mykey");
      REQUIRE(keys.at(1) == "throwaway");

      totp.del(throwaway);
      auto withoutThrowaway = totp.list();

      if (withThrowaway) {
        keys = nlohmann::json::parse(withoutThrowaway.value())["data"]["keys"];
        REQUIRE(keys.size() == 1);
        REQUIRE(keys.at(0) == "mykey");
      } else {
        REQUIRE(false);
      }
    } else {
      REQUIRE(false);
    }
  }
}
