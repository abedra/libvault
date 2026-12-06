#include "VaultClient.h"
#include "support/Mount.h"

std::optional<std::string>
Vault::Azure::Secrets::configure(const Parameters &parameters) {
  return Vault::HttpConsumer::post(client_, getUrl(Path{"config"}), parameters);
}

std::optional<std::string> Vault::Azure::Secrets::readConfiguration() {
  return Vault::HttpConsumer::get(client_, getUrl(Path{"config"}));
}

std::optional<std::string> Vault::Azure::Secrets::deleteConfiguration() {
  return Vault::HttpConsumer::del(client_, getUrl(Path{"config"}));
}

std::optional<std::string>
Vault::Azure::Secrets::createRole(const Path &path,
                                  const Parameters &parameters) {
  return Vault::HttpConsumer::post(client_, getUrl(Path{"roles/" + path}),
                                   parameters);
}

std::optional<std::string>
Vault::Azure::Secrets::updateRole(const Path &path,
                                  const Parameters &parameters) {
  return Vault::HttpConsumer::post(client_, getUrl(Path{"roles/" + path}),
                                   parameters);
}

std::optional<std::string> Vault::Azure::Secrets::listRoles() {
  return Vault::HttpConsumer::list(client_, getUrl(Path{"roles"}));
}

std::optional<std::string>
Vault::Azure::Secrets::generateCredentials(const Path &path) {
  return Vault::HttpConsumer::get(client_, getUrl(Path{"creds/" + path}));
}

Vault::Url Vault::Azure::Secrets::getUrl(const Path &path) {
  return client_.getUrl(helpers::mount_url(mount_), path);
}

std::optional<std::string> Vault::Azure::Secrets::readRole(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"roles/" + name}));
}

std::optional<std::string> Vault::Azure::Secrets::deleteRole(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"roles/" + name}));
}

std::optional<std::string> Vault::Azure::Secrets::rotateRoot() {
  return HttpConsumer::post(client_, getUrl(Path{"rotate-root"}), Parameters{});
}

std::optional<std::string>
Vault::Azure::Secrets::createStaticRole(const Path &name,
                                        const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"static-roles/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Azure::Secrets::updateStaticRole(const Path &name,
                                        const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"static-roles/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Azure::Secrets::importStaticRole(const Path &name,
                                        const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"static-roles/" + name + "/import"}), parameters);
}

std::optional<std::string>
Vault::Azure::Secrets::readStaticRole(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"static-roles/" + name}));
}

std::optional<std::string> Vault::Azure::Secrets::listStaticRoles() {
  return HttpConsumer::list(client_, getUrl(Path{"static-roles"}));
}

std::optional<std::string>
Vault::Azure::Secrets::deleteStaticRole(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"static-roles/" + name}));
}

std::optional<std::string>
Vault::Azure::Secrets::readStaticCredentials(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"static-creds/" + name}));
}

std::optional<std::string>
Vault::Azure::Secrets::generateStaticCredentialsToken(
    const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"static-creds/" + name + "/token"}), parameters);
}

std::optional<std::string> Vault::Azure::Secrets::rotateRole(const Path &name) {
  return HttpConsumer::post(client_, getUrl(Path{"rotate-role/" + name}),
                            Parameters{});
}
