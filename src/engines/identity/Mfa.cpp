#include "VaultClient.h"

std::optional<std::string> Vault::Identity::Mfa::listMethods() {
  return HttpConsumer::list(client_, getUrl(Path{"method"}));
}

std::optional<std::string> Vault::Identity::Mfa::readMethod(const Path &id) {
  return HttpConsumer::get(client_, getUrl(Path{"method/" + id}));
}

std::optional<std::string> Vault::Identity::Mfa::listMethods(const Path &type) {
  return HttpConsumer::list(client_, getUrl(Path{"method/" + type}));
}

std::optional<std::string>
Vault::Identity::Mfa::createMethod(const Path &type,
                                   const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"method/" + type}),
                            parameters);
}

std::optional<std::string> Vault::Identity::Mfa::readMethod(const Path &type,
                                                            const Path &id) {
  return HttpConsumer::get(client_, getUrl(Path{"method/" + type + "/" + id}));
}

std::optional<std::string>
Vault::Identity::Mfa::updateMethod(const Path &type, const Path &id,
                                   const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"method/" + type + "/" + id}),
                            parameters);
}

std::optional<std::string> Vault::Identity::Mfa::deleteMethod(const Path &type,
                                                              const Path &id) {
  return HttpConsumer::del(client_, getUrl(Path{"method/" + type + "/" + id}));
}

std::optional<std::string>
Vault::Identity::Mfa::generateTotp(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"method/totp/generate"}),
                            parameters);
}

std::optional<std::string>
Vault::Identity::Mfa::adminGenerateTotp(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"method/totp/admin-generate"}),
                            parameters);
}

std::optional<std::string>
Vault::Identity::Mfa::adminDestroyTotp(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"method/totp/admin-destroy"}),
                            parameters);
}

std::optional<std::string> Vault::Identity::Mfa::listLoginEnforcements() {
  return HttpConsumer::list(client_, getUrl(Path{"login-enforcement"}));
}

std::optional<std::string>
Vault::Identity::Mfa::readLoginEnforcement(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"login-enforcement/" + name}));
}

std::optional<std::string>
Vault::Identity::Mfa::createLoginEnforcement(const Path &name,
                                             const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"login-enforcement/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Identity::Mfa::updateLoginEnforcement(const Path &name,
                                             const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"login-enforcement/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Identity::Mfa::deleteLoginEnforcement(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"login-enforcement/" + name}));
}

Vault::Url Vault::Identity::Mfa::getUrl(const Path &path) {
  return client_.getUrl("/v1/identity/mfa/", path);
}
