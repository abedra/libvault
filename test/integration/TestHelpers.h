#pragma once

#include <catch2/catch_test_macros.hpp>
#include <iostream>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "VaultClient.h"
#include "json.hpp"

static std::string getOrDefault(const char *name,
                                const std::string &defaultValue) {
  auto value = std::getenv(name);

  return value ? value : defaultValue;
}

inline void responseErrorCallback(Vault::HttpResponse err) {
  std::cout << "Response error: " << err.statusCode << " " << err.url << " "
            << err.body << std::endl;
}

inline void emptyResponseErrorCallback(Vault::HttpResponse err) {}

template <typename T> void print_response(std::optional<T> response) {
  if (response) {
    std::cout << response.value() << std::endl;
  } else {
    std::cout << "Error" << std::endl;
  }
}

namespace TestHelpers {
// Parses a response that must be present.
inline nlohmann::json parse(const std::optional<std::string> &response) {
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

// Enables an auth method for the life of a test.
class TestAuthMount {
public:
  TestAuthMount(const Vault::Client &client, std::string path,
                const std::string &type)
      : auth_(client), path_(std::move(path)) {
    auth_.disable(path_);
    REQUIRE(auth_.enable(path_, {{"type", type}}));
  }
  ~TestAuthMount() { auth_.disable(path_); }
  TestAuthMount(const TestAuthMount &) = delete;
  TestAuthMount &operator=(const TestAuthMount &) = delete;

  [[nodiscard]] const Vault::Path &path() const { return path_; }

private:
  Vault::Sys::Auth auth_;
  Vault::Path path_;
};

namespace Token {
// A client that uses the given token, such as one from a user's login.
inline Vault::Client login(const std::string &value) {
  Vault::TokenStrategy tokenStrategy{Vault::Token{value}};
  Vault::HttpErrorCallback httpErrorCallback = [&](const std::string &err) {
    std::cout << err << std::endl;
  };

  Vault::Config config = Vault::ConfigBuilder()
                             .withHost(Vault::Host{"localhost"})
                             .withTlsEnabled(false)
                             .withDebug(false)
                             .build();

  return Vault::Client{config, std::move(tokenStrategy), httpErrorCallback,
                       responseErrorCallback};
}

// A client that uses the root token.
inline Vault::Client login() {
  return login(getOrDefault("VAULT_ROOT_TOKEN", ""));
}
} // namespace Token

namespace AppRole {
inline Vault::Client login() {
  Vault::RoleId roleId{getOrDefault("APPROLE_ROLE_ID", "")};
  Vault::SecretId secretId{getOrDefault("APPROLE_SECRET_ID", "")};
  Vault::AppRoleStrategy authStrategy{roleId, secretId};
  Vault::HttpErrorCallback httpErrorCallback = [&](const std::string &err) {
    std::cout << err << std::endl;
  };

  Vault::Config config = Vault::ConfigBuilder()
                             .withHost(Vault::Host{"localhost"})
                             .withTlsEnabled(false)
                             .withDebug(false)
                             .build();

  return Vault::Client{config, std::move(authStrategy), httpErrorCallback,
                       emptyResponseErrorCallback};
}
} // namespace AppRole

namespace WrappedAppRole {
inline Vault::Client login() {
  Vault::RoleId roleId{getOrDefault("APPROLE_ROLE_ID", "")};
  Vault::Token wrappedToken{getOrDefault("APPROLE_WRAPPED_TOKEN", "")};
  Vault::WrappedSecretAppRoleStrategy wrappedAuthStrategy{roleId, wrappedToken};
  Vault::HttpErrorCallback httpErrorCallback = [&](const std::string &err) {
    std::cout << err << std::endl;
  };

  Vault::Config config = Vault::ConfigBuilder()
                             .withHost(Vault::Host{"localhost"})
                             .withTlsEnabled(false)
                             .withDebug(false)
                             .build();

  return Vault::Client{config, std::move(wrappedAuthStrategy),
                       httpErrorCallback, responseErrorCallback};
}
} // namespace WrappedAppRole

namespace Ldap {
inline Vault::Client login() {
  auto username = getOrDefault("LDAP_USERNAME", "");
  auto password = getOrDefault("LDAP_PASSWORD", "");
  auto ldapStrategy = Vault::LdapStrategy{username, password};
  Vault::HttpErrorCallback httpErrorCallback = [&](const std::string &err) {
    std::cout << err << std::endl;
  };
  Vault::Config config = Vault::ConfigBuilder()
                             .withHost(Vault::Host{"localhost"})
                             .withTlsEnabled(false)
                             .withDebug(false)
                             .build();

  return Vault::Client{config, std::move(ldapStrategy), httpErrorCallback,
                       responseErrorCallback};
}
} // namespace Ldap
} // namespace TestHelpers

namespace KV {
inline void setValues(Vault::KeyValue kv, const Vault::Path &path) {
  Vault::Parameters data({
      {"foo", "world"},
      {"baz", "quux"},
      {"something", "something else"},
  });

  kv.create(path, data);
}

inline void assertListValues(Vault::KeyValue kv) {
  // TODO(abedra): Should probably refactor the list method, this doesn't make
  // much sense
  auto response = kv.list(Vault::Path{""});

  if (response) {
    std::vector<std::string> secrets =
        nlohmann::json::parse(response.value())["data"]["keys"];

    REQUIRE(secrets.size() == 1);
    REQUIRE(secrets.at(0) == "hello");
  } else {
    REQUIRE(false);
  }
}

inline void assertReadValues(
    Vault::KeyValue kv, const Vault::Path &path,
    Vault::KeyValue::Version version = Vault::KeyValue::Version::v2) {
  auto response = kv.read(path);

  if (response) {
    // KV v1 returns the secret as "data"; v2 nests it under "data" again,
    // beside the version's metadata.
    auto data = nlohmann::json::parse(response.value())["data"];
    std::unordered_map<std::string, std::string> secrets =
        version == Vault::KeyValue::Version::v1 ? data : data["data"];

    REQUIRE(secrets.size() == 3);

    auto baz = secrets.find("baz");
    REQUIRE(baz != secrets.end());
    REQUIRE(baz->second == "quux");
  } else {
    REQUIRE(false);
  }
}

inline void assertDeleteValues(Vault::KeyValue kv, const Vault::Path &path) {
  kv.del(path);

  REQUIRE(!kv.read(path));
}
} // namespace KV

namespace TestHelpers::Transit {
inline void assertHashPopulated(const std::optional<std::string> &response) {
  if (response) {
    std::string actual = nlohmann::json::parse(response.value())["data"]["sum"];

    REQUIRE(!actual.empty());
  } else {
    REQUIRE(false);
  }
}

inline void assertHmacPopulated(const std::optional<std::string> &response) {
  if (response) {
    std::string actual =
        nlohmann::json::parse(response.value())["data"]["hmac"];

    REQUIRE(!actual.empty());
  } else {
    REQUIRE(false);
  }
}

inline void
assertSignaturePopulated(const std::optional<std::string> &response) {
  if (response) {
    std::string actual =
        nlohmann::json::parse(response.value())["data"]["signature"];

    REQUIRE(!actual.empty());
  } else {
    REQUIRE(false);
  }
}
} // namespace TestHelpers::Transit
