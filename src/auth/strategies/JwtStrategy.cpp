#include "VaultClient.h"
#include "json.hpp"
#include "support/Mount.h"

std::optional<Vault::AuthenticationResponse>
Vault::JwtStrategy::authenticate(const Vault::Client &client) {
  return HttpConsumer::authenticate(
      client, getUrl(client, Vault::Path{"login"}), [this]() {
        nlohmann::json j;
        j = nlohmann::json::object();
        j["role"] = role_.value();
        j["jwt"] = jwt_.value();
        return j.dump();
      });
}

Vault::Url Vault::JwtStrategy::getUrl(const Vault::Client &client,
                                      const Vault::Path &path) {
  return client.getUrl(helpers::auth_mount_url(mount_), path);
}
