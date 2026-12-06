#include "VaultClient.h"
#include "json.hpp"
#include "support/Mount.h"

std::optional<Vault::AuthenticationResponse>
Vault::AppRoleStrategy::authenticate(const Vault::Client &client) {
  return Vault::HttpConsumer::authenticate(
      client, getUrl(client, Vault::Path{"login"}), [&]() {
        nlohmann::json j;
        j = nlohmann::json::object();
        j["role_id"] = roleId_.value();
        j["secret_id"] = secretId_.value();
        return j.dump();
      });
}

Vault::Url Vault::AppRoleStrategy::getUrl(const Vault::Client &client,
                                          const Vault::Path &path) {
  return client.getUrl(helpers::auth_mount_url(mount_), path);
}
