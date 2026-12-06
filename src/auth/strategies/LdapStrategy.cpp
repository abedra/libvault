#include <utility>

#include "VaultClient.h"
#include "json.hpp"
#include "support/Mount.h"

Vault::LdapStrategy::LdapStrategy(std::string username, std::string password)
    : username_(std::move(username)), password_(std::move(password)),
      mount_(Path{"ldap"}) {}

Vault::LdapStrategy::LdapStrategy(std::string username, std::string password,
                                  Path mount)
    : username_(std::move(username)), password_(std::move(password)),
      mount_(std::move(mount)) {}

std::optional<Vault::AuthenticationResponse>
Vault::LdapStrategy::authenticate(const Vault::Client &client) {
  return Vault::HttpConsumer::authenticate(
      client, getUrl(client, Vault::Path{username_}), [&]() {
        nlohmann::json j;
        j = nlohmann::json::object();
        j["password"] = password_;
        return j.dump();
      });
}

Vault::Url Vault::LdapStrategy::getUrl(const Vault::Client &client,
                                       const Vault::Path &username) const {
  return client.getUrl(helpers::auth_mount_url(mount_) + "login/", username);
}
