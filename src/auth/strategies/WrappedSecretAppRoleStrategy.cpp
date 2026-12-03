#include <utility>

#include "VaultClient.h"
#include "support/CreateJson.h"

Vault::WrappedSecretAppRoleStrategy::WrappedSecretAppRoleStrategy(
    Vault::RoleId roleId, Vault::Token token)
    : roleId_(std::move(roleId)), token_(std::move(token)) {}

std::optional<Vault::AuthenticationResponse>
Vault::WrappedSecretAppRoleStrategy::authenticate(const Client &client) {
  Vault::Sys sys(client);

  auto unwrapped = sys.unwrap(token_);
  if (!unwrapped) {
    return std::nullopt;
  }

  auto secretId =
      helpers::extract_string(unwrapped.value(), {"data", "secret_id"});
  if (!secretId) {
    return std::nullopt;
  }

  return AppRoleStrategy(roleId_, Vault::SecretId{std::move(*secretId)})
      .authenticate(client);
}
