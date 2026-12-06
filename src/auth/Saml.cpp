#include "VaultClient.h"
#include "support/Mount.h"

std::optional<std::string>
Vault::Saml::configure(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"config"}), parameters);
}

std::optional<std::string> Vault::Saml::readConfig() {
  return HttpConsumer::get(client_, getUrl(Path{"config"}));
}

std::optional<std::string>
Vault::Saml::createRole(const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"role/" + name}), parameters);
}

std::optional<std::string>
Vault::Saml::updateRole(const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"role/" + name}), parameters);
}

std::optional<std::string> Vault::Saml::readRole(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"role/" + name}));
}

std::optional<std::string> Vault::Saml::listRoles() {
  return HttpConsumer::list(client_, getUrl(Path{"role"}));
}

std::optional<std::string> Vault::Saml::deleteRole(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"role/" + name}));
}

std::optional<std::string>
Vault::Saml::ssoServiceUrl(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"sso_service_url"}),
                            parameters);
}

std::optional<std::string> Vault::Saml::token(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"token"}), parameters);
}

Vault::Url Vault::Saml::getUrl(const Path &path) {
  return client_.getUrl(helpers::auth_mount_url(mount_), path);
}
