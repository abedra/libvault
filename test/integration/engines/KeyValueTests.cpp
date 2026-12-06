#include <catch2/catch_test_macros.hpp>

#include "../TestHelpers.h"
#include "VaultClient.h"

TEST_CASE("KeyValue Functions") {
  Vault::Client vaultClient = TestHelpers::AppRole::login();

  SECTION("v1") {
    Vault::SecretMount secretMount{"legacy"};
    Vault::KeyValue kv(vaultClient, secretMount, Vault::KeyValue::Version::v1);
    Vault::Path path("hello");
    std::vector<int64_t> versions({1, 2, 3});

    SECTION("CRUD") {
      KV::setValues(kv, path);
      KV::assertListValues(kv);
      KV::assertReadValues(kv, path, Vault::KeyValue::Version::v1);
      KV::assertDeleteValues(kv, path);
    }

    SECTION("update") {
      REQUIRE(kv.update(path, {{"foo", "bar"}}));
      auto data = nlohmann::json::parse(kv.read(path).value())["data"];
      REQUIRE(data.size() == 1);
      REQUIRE(data["foo"] == "bar");
      kv.del(path);
    }

    SECTION("v2 only") {
      std::vector<std::optional<std::string>> responses;
      responses.push_back(kv.readConfig());
      responses.push_back(kv.updateConfig({}));
      responses.push_back(kv.readMetadata(path));
      responses.push_back(kv.updateMetadata(path, {}));
      responses.push_back(kv.deleteMetadata(path));
      responses.push_back(kv.del(path, versions));
      responses.push_back(kv.destroy(path, versions));
      responses.push_back(kv.undelete(path, versions));

      for (auto &response : responses) {
        REQUIRE(!response);
      }
    }
  }

  SECTION("v2") {
    Vault::KeyValue kv(vaultClient);
    Vault::Path path("hello");

    SECTION("CRUD") {
      KV::setValues(kv, path);
      KV::assertListValues(kv);
      KV::assertReadValues(kv, path);
      KV::assertDeleteValues(kv, path);
    }

    SECTION("Read previous version") {
      // Start from an empty version history so version 1 is ours, whatever
      // script/bootstrap or earlier tests wrote to this path.
      kv.deleteMetadata(path);
      KV::setValues(kv, path);

      Vault::Parameters data({
          {"foo", "updated"},
          {"baz", "updated"},
          {"something", "updated"},
      });

      kv.create(path, data);

      auto response = kv.read(path, Vault::SecretVersion{1});

      if (response) {
        std::unordered_map<std::string, std::string> secrets =
            nlohmann::json::parse(response.value())["data"]["data"];

        REQUIRE(secrets.size() == 3);

        auto baz = secrets.find("baz");
        REQUIRE(baz != secrets.end());
        REQUIRE(baz->second == "quux");
      } else {
        REQUIRE(false);
      }
    }

    SECTION("v1 only") {
      auto response = kv.update(path, {});
      REQUIRE(!response);
    }

    SECTION("config") {
      Vault::Parameters parameters({{"max_versions", "10"}});
      kv.updateConfig(parameters);

      auto response = kv.readConfig();
      if (response) {
        auto config = nlohmann::json::parse(response.value())["data"];

        REQUIRE(config["cas_required"] == false);
        REQUIRE(config["max_versions"] == 10);
      } else {
        REQUIRE(false);
      }
    }

    SECTION("metadata") {
      Vault::Parameters parameters({{"max_versions", "10"}});
      kv.updateMetadata(path, parameters);

      auto response = kv.readMetadata(path);
      if (response) {
        auto metadata = nlohmann::json::parse(response.value())["data"];

        REQUIRE(metadata["current_version"] > 0);
        REQUIRE(metadata["max_versions"] == 10);

        kv.deleteMetadata(path);
        response = kv.readMetadata(path);
        REQUIRE(!response);
      } else {
        REQUIRE(false);
      }
    }
  }
}

TEST_CASE("KeyValue paths") {
  Vault::Client vaultClient = TestHelpers::AppRole::login();
  Vault::KeyValue kv(vaultClient);

  SECTION("Characters that need percent-encoding round trip") {
    Vault::Path path{"enc?oded#path with spaces/caf\xC3\xA9"};
    Vault::Path parent{"enc?oded#path with spaces"};
    kv.deleteMetadata(path);

    REQUIRE(kv.create(path, {{"key", "value"}}));

    auto response = kv.read(path);
    REQUIRE(response);
    auto data = nlohmann::json::parse(response.value())["data"]["data"];
    REQUIRE(data["key"] == "value");

    // The secret is stored under exactly this name, not a truncated one.
    auto listing = kv.list(parent);
    REQUIRE(listing);
    std::vector<std::string> keys =
        nlohmann::json::parse(listing.value())["data"]["keys"];
    REQUIRE(keys == std::vector<std::string>{"caf\xC3\xA9"});

    kv.deleteMetadata(path);
  }

  SECTION("Dot segments cannot escape the mount") {
    // Resolved client-side this would request /v1/sys/health, which answers
    // any client. Sent as-is, Vault redirects it and the request fails.
    REQUIRE_FALSE(kv.read(Vault::Path{"../../sys/health"}));
  }
}
