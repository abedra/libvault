#include "VaultClient.h"
#include "support/Mount.h"

std::optional<std::string> Vault::KubernetesSecrets::check() {
  return HttpConsumer::get(client_, getUrl(Path{"check"}));
}

std::optional<std::string>
Vault::KubernetesSecrets::configure(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"config"}), parameters);
}

std::optional<std::string> Vault::KubernetesSecrets::readConfiguration() {
  return HttpConsumer::get(client_, getUrl(Path{"config"}));
}

std::optional<std::string> Vault::KubernetesSecrets::deleteConfiguration() {
  return HttpConsumer::del(client_, getUrl(Path{"config"}));
}

std::optional<std::string>
Vault::KubernetesSecrets::createRole(const Path &name,
                                     const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"roles/" + name}), parameters);
}

std::optional<std::string>
Vault::KubernetesSecrets::updateRole(const Path &name,
                                     const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"roles/" + name}), parameters);
}

std::optional<std::string>
Vault::KubernetesSecrets::readRole(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"roles/" + name}));
}

std::optional<std::string> Vault::KubernetesSecrets::listRoles() {
  return HttpConsumer::list(client_, getUrl(Path{"roles"}));
}

std::optional<std::string>
Vault::KubernetesSecrets::deleteRole(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"roles/" + name}));
}

std::optional<std::string>
Vault::KubernetesSecrets::generateCredentials(const Path &name,
                                              const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"creds/" + name}), parameters);
}

Vault::Url Vault::KubernetesSecrets::getUrl(const Path &path) {
  return client_.getUrl(helpers::mount_url(mount_), path);
}
