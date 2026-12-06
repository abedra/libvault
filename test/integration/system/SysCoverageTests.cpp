#include <algorithm>
#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "json.hpp"

#include "../TestHelpers.h"
#include "VaultClient.h"

// More /sys endpoints that the open-source dev server supports. Endpoints
// that would seal the server, step it down or need an unseal key are left to
// the unit tests.

using TestHelpers::parse;
using TestHelpers::TestMount;

namespace {
// A database secrets engine whose credentials are leases Vault can renew.
class LeaseSource {
public:
  explicit LeaseSource(const Vault::Client &client)
      : mount_(client, "libvault-leases", "database"),
        database_(client, mount_.mount()) {
    REQUIRE(database_.configureConnection(
        Vault::Path{"postgres"},
        {{"plugin_name", "postgresql-database-plugin"},
         {"allowed_roles", "reader"},
         {"connection_url", "postgresql://postgres:postgres@postgres:5432/"
                            "vault?sslmode=disable"}}));
    REQUIRE(database_.createRole(
        Vault::Path{"reader"},
        {{"db_name", "postgres"},
         {"default_ttl", "1h"},
         {"max_ttl", "24h"},
         {"creation_statements",
          R"(CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';)"}}));
  }

  std::string lease() {
    return parse(
        database_.generateCredentials(Vault::Path{"reader"}))["lease_id"];
  }

  [[nodiscard]] std::string prefix() const {
    return mount_.mount().value() + "/creds/reader";
  }

private:
  TestMount mount_;
  Vault::Database database_;
};
} // namespace

TEST_CASE("Sys::Policy and Sys::Policies::ACL manage policies") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  const std::string rules = R"(path "secret/*" { capabilities = ["read"] })";

  SECTION("policy") {
    Vault::Sys::Policy policy(vaultClient);
    const Vault::Path name{"libvault-policy"};
    REQUIRE(policy.create(name, {{"policy", rules}}));
    REQUIRE(parse(policy.read(name))["rules"] == rules);
    REQUIRE(policy.update(
        name, {{"policy", R"(path "kv/*" { capabilities = ["list"] })"}}));
    auto names = parse(policy.list())["policies"];
    REQUIRE(std::find(names.begin(), names.end(), "libvault-policy") !=
            names.end());
    REQUIRE(policy.del(name));
    REQUIRE_FALSE(policy.read(name));
  }

  SECTION("acl") {
    Vault::Sys::Policies::ACL acl(vaultClient);
    const Vault::Path name{"libvault-acl"};
    REQUIRE(acl.create(name, {{"policy", rules}}));
    REQUIRE(parse(acl.read(name))["data"]["policy"] == rules);
    REQUIRE(acl.update(name, {{"policy", rules}}));
    REQUIRE(parse(acl.list())["data"]["keys"].size() >= 1);
    REQUIRE(acl.del(name));
    REQUIRE_FALSE(acl.read(name));
  }

  SECTION("password policy read and update") {
    Vault::Sys::Policies::Password password(vaultClient);
    const Vault::Path name{"libvault-password"};
    const auto policy = [](int length) {
      return "length = " + std::to_string(length) +
             "\nrule \"charset\" {\n  charset = \"abcdef\"\n}\n";
    };
    REQUIRE(password.create(name, {{"policy", policy(12)}}));
    REQUIRE(password.update(name, {{"policy", policy(16)}}));
    REQUIRE(parse(password.read(name))["data"]["policy"] == policy(16));
    REQUIRE(password.del(name));
  }
}

TEST_CASE("Sys capabilities") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys sys(vaultClient);
  const std::vector<std::string> paths{"secret/foo"};

  REQUIRE(parse(sys.capabilitiesSelf({{"paths", paths}}))["capabilities"] ==
          std::vector<std::string>{"root"});

  auto token =
      parse(Vault::Tokens(vaultClient)
                .createToken({{"policies", std::vector<std::string>{"default"}},
                              {"ttl", "5m"}}));
  const std::string id = token["auth"]["client_token"];
  const std::string accessor = token["auth"]["accessor"];
  REQUIRE(parse(sys.capabilities(
              {{"paths", paths}, {"token", id}}))["capabilities"] ==
          std::vector<std::string>{"deny"});
  REQUIRE(parse(sys.capabilitiesAccessor(
              {{"paths", paths}, {"accessor", accessor}}))["capabilities"] ==
          std::vector<std::string>{"deny"});
}

TEST_CASE("Sys audit devices and request headers") {
  Vault::Client vaultClient = TestHelpers::Token::login();

  SECTION("audit device") {
    Vault::Sys::Audit audit(vaultClient);
    Vault::Sys sys(vaultClient);
    const Vault::Path path{"libvault-audit"};
    audit.disable(path);
    REQUIRE(audit.enable(path, {{"type", "file"}},
                         {{"file_path", "stdout"}, {"hmac_accessor", "true"}}));
    REQUIRE(parse(audit.read())["data"].contains("libvault-audit/"));
    auto hash = parse(sys.auditHash(path, {{"input", "libvault"}}));
    REQUIRE(hash["hash"].get<std::string>().rfind("hmac-sha256:", 0) == 0);
    REQUIRE(audit.disable(path));
  }

  SECTION("audited request headers") {
    Vault::Sys::Auditing auditing(vaultClient);
    const Vault::Path header{"X-Libvault-Test"};
    REQUIRE(auditing.create(header, {{"hmac", "false"}}));
    REQUIRE(auditing.update(header, {{"hmac", "true"}}));
    REQUIRE(parse(auditing.read(header))["data"]["X-Libvault-Test"]["hmac"] ==
            true);
    REQUIRE(parse(auditing.list())["headers"].contains("x-libvault-test"));
    REQUIRE(auditing.del(header));
  }
}

TEST_CASE("Sys::Leases read, list, renew and revoke") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  LeaseSource source(vaultClient);
  Vault::Sys::Leases leases(vaultClient);

  const std::string lease = source.lease();
  REQUIRE(parse(leases.read({{"lease_id", lease}}))["data"]["id"] == lease);
  REQUIRE(
      parse(leases.list(Vault::Path{source.prefix()}))["data"]["keys"].size() ==
      1);
  REQUIRE(parse(leases.renew(
              {{"lease_id", lease}, {"increment", 600}}))["lease_id"] == lease);
  REQUIRE(leases.revoke({{"lease_id", lease}}));
  REQUIRE_FALSE(leases.read({{"lease_id", lease}}));

  source.lease();
  REQUIRE(leases.revokePrefix(Vault::Path{source.prefix()}, {}));
  source.lease();
  REQUIRE(leases.revokeForce(Vault::Path{source.prefix()}, {}));
  REQUIRE_FALSE(leases.list(Vault::Path{source.prefix()}));
  REQUIRE(leases.tidy({}));
}

TEST_CASE("Sys::Mounts read and tune") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  TestMount mount(vaultClient, "libvault-mounts", "kv");
  Vault::Sys::Mounts mounts(vaultClient);

  REQUIRE(parse(mounts.list())["data"].contains("libvault-mounts/"));
  REQUIRE(parse(mounts.read())["data"].contains("libvault-mounts/"));
  REQUIRE(
      parse(mounts.readUi())["data"]["secret"].contains("libvault-mounts/"));
  REQUIRE(mounts.tuneConfiguration(
      mount.mount(), {{"default_lease_ttl", 600}, {"description", "tuned"}}));
  auto tuned = parse(mounts.readConfiguration(mount.mount()));
  REQUIRE(tuned["data"]["default_lease_ttl"] == 600);
  REQUIRE(tuned["data"]["description"] == "tuned");
}

TEST_CASE("Sys#remount moves a mount") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::Mounts mounts(vaultClient);
  const Vault::SecretMount from{"libvault-remount-from"};
  const Vault::SecretMount to{"libvault-remount-to"};
  mounts.disable(from);
  mounts.disable(to);
  REQUIRE(mounts.enable(from, {{"type", "kv"}}, {}, {}));

  REQUIRE(parse(Vault::Sys(vaultClient)
                    .remount({{"from", from.value()}, {"to", to.value()}}))
              .contains("migration_id"));

  // The move runs in the background.
  bool moved = false;
  for (int i = 0; i < 50 && !moved; i++) {
    moved = parse(mounts.list())["data"].contains("libvault-remount-to/");
    if (!moved) {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }
  REQUIRE(moved);
  REQUIRE(mounts.disable(to));
}

TEST_CASE("Sys::Tools random bytes and hashes") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::Tools tools(vaultClient);

  auto random = parse(tools.random(Vault::Path{"16"}, {{"format", "hex"}}));
  REQUIRE(random["data"]["random_bytes"].get<std::string>().size() == 32);

  // sha2-256 of "libvault", base64 encoded as Vault expects its input.
  auto hash = parse(tools.hash(
      Vault::Algorithms::SHA2_256,
      {{"input", Vault::Base64::encode("libvault")}, {"format", "hex"}}));
  REQUIRE(hash["data"]["sum"] ==
          "51b674ee94fcd49d7e5488b45b5ac148322bc6709a4e465241d95dc1021fc910");
}

TEST_CASE("Sys status and diagnostics") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys sys(vaultClient);

  REQUIRE(parse(sys.sealStatus())["sealed"] == false);
  REQUIRE(parse(sys.keyStatus())["data"].contains("term"));
  REQUIRE(parse(sys.hostInfo())["data"].contains("host"));
  REQUIRE(parse(sys.state())["data"].contains("listeners"));
  REQUIRE(parse(sys.metrics()).contains("Gauges"));
  REQUIRE(parse(sys.openApi()).contains("paths"));
  REQUIRE(parse(Vault::Sys::Init(vaultClient).read())["initialized"] == true);
  // An initialized server refuses to initialize again.
  REQUIRE_FALSE(Vault::Sys::Init(vaultClient)
                    .start({{"secret_shares", 1}, {"secret_threshold", 1}}));
}

TEST_CASE("Sys#rotate adds a key term") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys sys(vaultClient);

  const int before = parse(sys.keyStatus())["data"]["term"];
  REQUIRE(sys.rotate());
  REQUIRE(parse(sys.keyStatus())["data"]["term"] == before + 1);
}

TEST_CASE("Sys::GenerateRoot start, read and cancel, and decodeToken") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::GenerateRoot generateRoot(vaultClient);
  generateRoot.cancel();

  auto started = parse(generateRoot.start({}));
  REQUIRE(started["started"] == true);
  const std::string otp = started["otp"];
  REQUIRE(parse(generateRoot.read())["nonce"] == started["nonce"]);
  REQUIRE(generateRoot.cancel());
  REQUIRE(parse(generateRoot.read())["started"] == false);

  // Vault encodes a generated root token as base64(token XOR otp).
  std::string token(otp.size(), 'a');
  std::string encoded;
  for (size_t i = 0; i < otp.size(); i++) {
    encoded += static_cast<char>(token[i] ^ otp[i]);
  }
  encoded = Vault::Base64::encode(encoded);
  while (!encoded.empty() && encoded.back() == '=') {
    encoded.pop_back();
  }
  REQUIRE(parse(Vault::Sys(vaultClient)
                    .decodeToken({{"encoded_token", encoded},
                                  {"otp", otp}}))["data"]["token"] == token);
}

TEST_CASE("Sys::Cors configure, read and delete") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::Cors cors(vaultClient);

  REQUIRE(cors.configure({{"allowed_origins", std::vector<std::string>{
                                                  "https://libvault.test"}}}));
  auto read = parse(cors.read());
  REQUIRE(read["data"]["enabled"] == true);
  REQUIRE(read["data"]["allowed_origins"] ==
          std::vector<std::string>{"https://libvault.test"});
  REQUIRE(cors.del());
  REQUIRE(parse(cors.read())["data"]["enabled"] == false);
}

TEST_CASE("Sys::Pprof profiles") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::Pprof pprof(vaultClient);

  REQUIRE(pprof.index()->find("goroutine") != std::string::npos);
  REQUIRE(pprof.cmdline()->find("vault") != std::string::npos);
  REQUIRE_FALSE(pprof.goroutine()->empty());
  REQUIRE_FALSE(pprof.heap()->empty());
  REQUIRE(pprof.symbol());
}

TEST_CASE("Sys::Counters entities") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  REQUIRE(
      parse(Vault::Sys::Counters(vaultClient).entities())["data"]["counters"]
          .contains("entities"));
}

TEST_CASE("Sys::Loggers and Sys::Quotas update") {
  Vault::Client vaultClient = TestHelpers::Token::login();

  SECTION("loggers") {
    Vault::Sys::Loggers loggers(vaultClient);
    REQUIRE(loggers.update({{"level", "debug"}}));
    REQUIRE(parse(loggers.read())["data"]["core"] == "debug");
    REQUIRE(loggers.revert());
    REQUIRE(parse(loggers.read())["data"]["core"] != "debug");
  }

  SECTION("rate limit quota") {
    Vault::Sys::Quotas quotas(vaultClient);
    const Vault::Path name{"libvault-update"};
    REQUIRE(quotas.createRateLimit(name, {{"rate", "1000"}}));
    REQUIRE(quotas.updateRateLimit(name, {{"rate", "500"}}));
    REQUIRE(parse(quotas.readRateLimit(name))["data"]["rate"] == 500);
    REQUIRE(quotas.deleteRateLimit(name));
  }
}

TEST_CASE("Sys::UI lists and reads headers") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::UI ui(vaultClient);
  const Vault::Path header{"X-Libvault-List"};

  REQUIRE(ui.configure(header, {{"values", std::vector<std::string>{"a"}}}));
  REQUIRE(parse(ui.list())["data"]["keys"].size() >= 1);
  REQUIRE(parse(ui.read(header))["data"]["value"] == "a");
  REQUIRE(ui.del(header));
}

TEST_CASE("Sys::Plugins read a builtin plugin") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  Vault::Sys::Plugins plugins(vaultClient);

  REQUIRE(parse(plugins.list())["data"].contains("auth"));
  REQUIRE(parse(plugins.read(Vault::Path{"auth"},
                             Vault::Path{"userpass"}))["data"]["builtin"] ==
          true);
}

TEST_CASE("Sys::LockedUsers unlock") {
  Vault::Client vaultClient = TestHelpers::Token::login();
  auto auth = parse(Vault::Sys::Auth(vaultClient).list());
  const std::string accessor = auth["data"]["token/"]["accessor"];

  // Unlocking a user that is not locked succeeds and changes nothing.
  REQUIRE(Vault::Sys::LockedUsers(vaultClient)
              .unlock(Vault::Path{accessor}, Vault::Path{"libvault"}));
}
