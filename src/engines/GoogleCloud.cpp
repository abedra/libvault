#include "VaultClient.h"
#include "support/Mount.h"

std::optional<std::string>
Vault::GoogleCloud::Secrets::configure(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"config"}), parameters);
}

std::optional<std::string> Vault::GoogleCloud::Secrets::rotateRoot() {
  return HttpConsumer::post(client_, getUrl(Path{"config/rotate-root"}),
                            Parameters{});
}

std::optional<std::string> Vault::GoogleCloud::Secrets::readConfig() {
  return HttpConsumer::get(client_, getUrl(Path{"config"}));
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::createRoleset(const Path &path,
                                           const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"roleset/" + path}),
                            parameters);
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::updateRoleset(const Path &path,
                                           const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"roleset/" + path}),
                            parameters);
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::rotateRolesetAccount(const Path &path) {
  return HttpConsumer::post(
      client_, getUrl(Path{"roleset/" + path + "/rotate"}), Parameters{});
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::rotateRolesetAccountKey(const Path &path) {
  return HttpConsumer::post(
      client_, getUrl(Path{"roleset/" + path + "/rotate-key"}), Parameters{});
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::readRoleset(const Path &path) {
  return HttpConsumer::get(client_, getUrl(Path{"roleset/" + path}));
}

std::optional<std::string> Vault::GoogleCloud::Secrets::listRolesets() {
  return HttpConsumer::list(client_, getUrl(Path{"rolesets"}));
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::deleteRoleset(const Path &path) {
  return HttpConsumer::del(client_, getUrl(Path{"roleset/" + path}));
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::generateSecretToken(const Path &path) {
  return HttpConsumer::get(client_, getUrl(Path{"token/" + path}));
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::generateSecretKey(const Path &path) {
  return HttpConsumer::get(client_, getUrl(Path{"key/" + path}));
}

Vault::Url Vault::GoogleCloud::Secrets::getUrl(const Path &path) {
  return client_.getUrl(helpers::mount_url(mount_), path);
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::generateRolesetToken(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"roleset/" + name + "/token"}));
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::generateRolesetKey(const Path &name,
                                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"roleset/" + name + "/key"}),
                            parameters);
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::createStaticAccount(const Path &name,
                                                 const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"static-account/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::updateStaticAccount(const Path &name,
                                                 const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"static-account/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::readStaticAccount(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"static-account/" + name}));
}

std::optional<std::string> Vault::GoogleCloud::Secrets::listStaticAccounts() {
  return HttpConsumer::list(client_, getUrl(Path{"static-accounts"}));
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::deleteStaticAccount(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"static-account/" + name}));
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::rotateStaticAccountKey(const Path &name) {
  return HttpConsumer::post(
      client_, getUrl(Path{"static-account/" + name + "/rotate-key"}),
      Parameters{});
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::generateStaticAccountToken(const Path &name) {
  return HttpConsumer::get(client_,
                           getUrl(Path{"static-account/" + name + "/token"}));
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::generateStaticAccountKey(
    const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"static-account/" + name + "/key"}), parameters);
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::createImpersonatedAccount(
    const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"impersonated-account/" + name}), parameters);
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::updateImpersonatedAccount(
    const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"impersonated-account/" + name}), parameters);
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::readImpersonatedAccount(const Path &name) {
  return HttpConsumer::get(client_,
                           getUrl(Path{"impersonated-account/" + name}));
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::listImpersonatedAccounts() {
  return HttpConsumer::list(client_, getUrl(Path{"impersonated-accounts"}));
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::deleteImpersonatedAccount(const Path &name) {
  return HttpConsumer::del(client_,
                           getUrl(Path{"impersonated-account/" + name}));
}

std::optional<std::string>
Vault::GoogleCloud::Secrets::generateImpersonatedAccountToken(
    const Path &name) {
  return HttpConsumer::get(
      client_, getUrl(Path{"impersonated-account/" + name + "/token"}));
}
