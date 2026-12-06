#include "VaultClient.h"
#include "support/Mount.h"

std::optional<std::string>
Vault::KeyManagement::createKey(const Path &name,
                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"key/" + name}), parameters);
}

std::optional<std::string>
Vault::KeyManagement::updateKey(const Path &name,
                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"key/" + name}), parameters);
}

std::optional<std::string> Vault::KeyManagement::readKey(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"key/" + name}));
}

std::optional<std::string> Vault::KeyManagement::listKeys() {
  return HttpConsumer::list(client_, getUrl(Path{"key"}));
}

std::optional<std::string> Vault::KeyManagement::deleteKey(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"key/" + name}));
}

std::optional<std::string> Vault::KeyManagement::rotateKey(const Path &name) {
  return HttpConsumer::post(client_, getUrl(Path{"key/" + name + "/rotate"}),
                            Parameters{});
}

std::optional<std::string>
Vault::KeyManagement::listKeyProviders(const Path &name) {
  return HttpConsumer::list(client_, getUrl(Path{"key/" + name + "/kms"}));
}

std::optional<std::string>
Vault::KeyManagement::createProvider(const Path &name,
                                     const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"kms/" + name}), parameters);
}

std::optional<std::string>
Vault::KeyManagement::updateProvider(const Path &name,
                                     const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"kms/" + name}), parameters);
}

std::optional<std::string>
Vault::KeyManagement::readProvider(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"kms/" + name}));
}

std::optional<std::string> Vault::KeyManagement::listProviders() {
  return HttpConsumer::list(client_, getUrl(Path{"kms"}));
}

std::optional<std::string>
Vault::KeyManagement::deleteProvider(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"kms/" + name}));
}

std::optional<std::string>
Vault::KeyManagement::distributeKey(const Path &name, const Path &key,
                                    const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"kms/" + name + "/key/" + key}), parameters);
}

std::optional<std::string>
Vault::KeyManagement::readDistributedKey(const Path &name, const Path &key) {
  return HttpConsumer::get(client_,
                           getUrl(Path{"kms/" + name + "/key/" + key}));
}

std::optional<std::string>
Vault::KeyManagement::listDistributedKeys(const Path &name) {
  return HttpConsumer::list(client_, getUrl(Path{"kms/" + name + "/key"}));
}

std::optional<std::string>
Vault::KeyManagement::removeDistributedKey(const Path &name, const Path &key) {
  return HttpConsumer::del(client_,
                           getUrl(Path{"kms/" + name + "/key/" + key}));
}

Vault::Url Vault::KeyManagement::getUrl(const Path &path) {
  return client_.getUrl(helpers::mount_url(mount_), path);
}
