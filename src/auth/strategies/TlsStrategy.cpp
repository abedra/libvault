#include "VaultClient.h"
#include "support/Mount.h"

std::optional<Vault::AuthenticationResponse>
Vault::TlsStrategy::authenticate(const Client &client) {
  return HttpConsumer::authenticate(client, getUrl(client), cert_, key_);
}

Vault::Url Vault::TlsStrategy::getUrl(const Vault::Client &client) const {
  return client.getUrl(helpers::auth_mount_url(mount_), Path{"login"});
}
