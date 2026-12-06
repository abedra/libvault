#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <optional>
#include <thread>

#include "json.hpp"

#include "../TestHelpers.h"
#include "VaultClient.h"

// /sys endpoints that the open-source dev server supports. Raft needs raft
// storage, and replication, managed keys, secrets sync and lease count quotas
// need Vault Enterprise, so those are covered by the unit tests only.

namespace {
nlohmann::json parse(const std::optional<std::string> &response) {
  REQUIRE(response);
  return nlohmann::json::parse(response.value());
}
} // namespace

TEST_CASE("Sys status endpoints") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys sys(vaultClient);

  SECTION("ha-status") { REQUIRE(sys.haStatus()); }

  SECTION("version-history") {
    REQUIRE(parse(sys.versionHistory())["data"].contains("keys"));
  }

  SECTION("seal-backend-status") { REQUIRE(sys.sealBackendStatus()); }

  SECTION("in-flight-req") { REQUIRE(sys.inFlightRequests()); }

  SECTION("experiments") { REQUIRE(sys.experiments()); }

  SECTION("resultant-acl") {
    REQUIRE(parse(sys.resultantAcl())["data"]["root"] == true);
  }
}

TEST_CASE("Sys::Counters activity and configuration") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::Counters counters(vaultClient);

  REQUIRE(parse(counters.readConfiguration())["data"].contains("enabled"));
  REQUIRE(counters.configure({{"enabled", "default"}}));
  REQUIRE(counters.activityMonthly());
  REQUIRE(counters.activity({{"start_time", "2026-01-01T00:00:00Z"},
                             {"end_time", "2026-12-31T00:00:00Z"}}));
}

TEST_CASE("Sys::Rekey start, read and cancel") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::Rekey rekey(vaultClient);

  auto started =
      parse(rekey.start({{"secret_shares", 1}, {"secret_threshold", 1}}));
  REQUIRE(started["started"] == true);
  const std::string nonce = started["nonce"];

  REQUIRE(parse(rekey.read())["nonce"] == nonce);
  REQUIRE(rekey.cancel({{"nonce", nonce}}));
  REQUIRE(parse(rekey.read())["started"] == false);
}

TEST_CASE("Sys::Quotas rate limits") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::Quotas quotas(vaultClient);
  const Vault::Path name{"libvault-test"};

  REQUIRE(parse(quotas.readConfiguration())["data"].contains(
      "rate_limit_exempt_paths"));
  REQUIRE(quotas.createRateLimit(name, {{"rate", "1000"}}));
  REQUIRE(parse(quotas.readRateLimit(name))["data"]["rate"] == 1000);
  REQUIRE(parse(quotas.listRateLimits())["data"]["keys"].size() >= 1);
  REQUIRE(quotas.deleteRateLimit(name));
}

TEST_CASE("Sys::Loggers set, read and revert levels") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::Loggers loggers(vaultClient);
  const Vault::Path core{"core"};

  REQUIRE(loggers.update(core, {{"level", "debug"}}));
  REQUIRE(parse(loggers.read(core))["data"]["core"] == "debug");
  REQUIRE(loggers.revert(core));
  REQUIRE(parse(loggers.read())["data"].contains("core"));
}

TEST_CASE("Sys::LockedUsers read") {
  Vault::Client vaultClient = TestHelpers::Token::login();

  REQUIRE(Vault::Sys::LockedUsers(vaultClient).read());
}

TEST_CASE("Sys::Policies::Password create, generate and delete") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::Policies::Password password(vaultClient);
  const Vault::Path name{"libvault-test"};

  REQUIRE(password.create(
      name, {{"policy", "length = 20\nrule \"charset\" {\n"
                        "  charset = \"abcdefghijklmnopqrstuvwxyz\"\n}\n"}}));
  REQUIRE(parse(password.generate(name))["data"]["password"]
              .get<std::string>()
              .size() == 20);
  REQUIRE(parse(password.list())["data"]["keys"].size() >= 1);
  REQUIRE(password.del(name));
}

TEST_CASE("Sys::PluginRuntimes register, read and delete") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::PluginRuntimes runtimes(vaultClient);
  const Vault::Path type{"container"};
  const Vault::Path name{"libvault-test"};

  REQUIRE(runtimes.reg(type, name, {{"oci_runtime", "runsc"}}));
  REQUIRE(runtimes.read(type, name));
  REQUIRE(runtimes.list(type));
  REQUIRE(runtimes.del(type, name));
}

TEST_CASE("Sys configuration and UI endpoints") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys sys(vaultClient);

  REQUIRE(parse(sys.readRotationConfiguration())["data"].contains(
      "max_operations"));
  REQUIRE(sys.configureRotation({{"enabled", "true"}}));
  REQUIRE(sys.activationFlags());
  REQUIRE(sys.uiFeatureFlags());
  REQUIRE(sys.uiUnauthenticatedMessages());
  REQUIRE(sys.uiAuthenticatedMessages());
  REQUIRE(sys.uiNamespaces());
}

TEST_CASE("Sys::Plugins list by type and pins") {
  Vault::Client vaultClient = TestHelpers::Token::login();

  REQUIRE(parse(Vault::Sys::Plugins(vaultClient)
                    .list(Vault::Path{"auth"}))["data"]["keys"]
              .size() >= 1);
  REQUIRE(Vault::Sys::PluginPins(vaultClient).list());
}

TEST_CASE("Sys::UI reads a multivalue header") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::UI ui(vaultClient);
  const Vault::Path header{"X-Libvault-Test"};

  REQUIRE(
      ui.configure(header, {{"values", std::vector<std::string>{"a", "b"}}}));
  REQUIRE(parse(ui.read(header, {{"multivalue", "true"}}))["data"]["values"]
              .size() == 2);
  REQUIRE(ui.del(header));
}

TEST_CASE("Sys#monitor streams log lines") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys sys(vaultClient);
  Vault::Sys::Mounts mounts(vaultClient);
  const Vault::SecretMount mount{"libvault-monitor-test"};
  std::atomic<bool> received{false};
  std::string log;

  std::thread monitor([&] {
    REQUIRE(sys.monitor({{"log_level", "info"}}, [&](const std::string &chunk) {
      log += chunk;
      received = true;
      return false;
    }));
  });

  // Mounting and unmounting logs at info. Repeat until the monitor, which
  // connects in the background, sees a line.
  while (!received) {
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    mounts.enable(mount, {{"type", "kv"}}, {}, {});
    mounts.disable(mount);
  }
  monitor.join();

  REQUIRE(log.find("mount") != std::string::npos);
}
