#include "VaultClient.h"
#include "support/Mount.h"

std::optional<std::string>
Vault::TerraformCloud::configure(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"config"}), parameters);
}

std::optional<std::string> Vault::TerraformCloud::readConfiguration() {
  return HttpConsumer::get(client_, getUrl(Path{"config"}));
}

std::optional<std::string> Vault::TerraformCloud::deleteConfiguration() {
  return HttpConsumer::del(client_, getUrl(Path{"config"}));
}

std::optional<std::string> Vault::TerraformCloud::rotateRoot() {
  return HttpConsumer::post(client_, getUrl(Path{"rotate-root"}), Parameters{});
}

std::optional<std::string>
Vault::TerraformCloud::createRole(const Path &name,
                                  const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"role/" + name}), parameters);
}

std::optional<std::string>
Vault::TerraformCloud::updateRole(const Path &name,
                                  const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"role/" + name}), parameters);
}

std::optional<std::string> Vault::TerraformCloud::readRole(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"role/" + name}));
}

std::optional<std::string> Vault::TerraformCloud::listRoles() {
  return HttpConsumer::list(client_, getUrl(Path{"role"}));
}

std::optional<std::string> Vault::TerraformCloud::deleteRole(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"role/" + name}));
}

std::optional<std::string> Vault::TerraformCloud::rotateRole(const Path &name) {
  return HttpConsumer::post(client_, getUrl(Path{"rotate-role/" + name}),
                            Parameters{});
}

std::optional<std::string>
Vault::TerraformCloud::generateCredentials(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"creds/" + name}));
}

Vault::Url Vault::TerraformCloud::getUrl(const Path &path) {
  return client_.getUrl(helpers::mount_url(mount_), path);
}
