#include "VaultClient.h"
#include "support/Mount.h"

std::optional<std::string>
Vault::AWS::Secrets::configureRoot(const Parameters &parameters) {
  return Vault::HttpConsumer::post(client_, getUrl(Path{"config/root"}),
                                   parameters);
}

std::optional<std::string> Vault::AWS::Secrets::readRoot() {
  return Vault::HttpConsumer::get(client_, getUrl(Path{"config/root"}));
}

std::optional<std::string> Vault::AWS::Secrets::rotateRoot() {
  return Vault::HttpConsumer::post(client_, getUrl(Path{"config/rotate-root"}),
                                   Parameters{});
}

std::optional<std::string>
Vault::AWS::Secrets::configureLease(const Parameters &parameters) {
  return Vault::HttpConsumer::post(client_, getUrl(Path{"config/lease"}),
                                   parameters);
}

std::optional<std::string> Vault::AWS::Secrets::readLease() {
  return Vault::HttpConsumer::get(client_, getUrl(Path{"config/lease"}));
}

std::optional<std::string>
Vault::AWS::Secrets::createRole(const Path &path,
                                const Parameters &parameters) {
  return Vault::HttpConsumer::post(client_, getUrl(Path{"roles/" + path}),
                                   parameters);
}

std::optional<std::string>
Vault::AWS::Secrets::updateRole(const Path &path,
                                const Parameters &parameters) {
  return Vault::HttpConsumer::post(client_, getUrl(Path{"roles/" + path}),
                                   parameters);
}

std::optional<std::string> Vault::AWS::Secrets::readRole(const Path &path) {
  return Vault::HttpConsumer::get(client_, getUrl(Path{"roles/" + path}));
}

std::optional<std::string> Vault::AWS::Secrets::listRoles() {
  return Vault::HttpConsumer::list(client_, getUrl(Path{"roles"}));
}

std::optional<std::string> Vault::AWS::Secrets::deleteRole(const Path &path) {
  return Vault::HttpConsumer::del(client_, getUrl(Path{"roles/" + path}));
}

std::optional<std::string>
Vault::AWS::Secrets::generateCredentials(const Path &path) {
  return Vault::HttpConsumer::get(client_, getUrl(Path{"creds/" + path}));
}

std::optional<std::string>
Vault::AWS::Secrets::generateStsCredentials(const Path &path) {
  return Vault::HttpConsumer::get(client_, getUrl(Path{"sts/" + path}));
}

Vault::Url Vault::AWS::Secrets::getUrl(const Path &path) {
  return client_.getUrl(helpers::mount_url(mount_), path);
}

std::optional<std::string>
Vault::AWS::Secrets::generateCredentials(const Path &name,
                                         const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"creds/" + name}), parameters);
}

std::optional<std::string>
Vault::AWS::Secrets::createStaticRole(const Path &name,
                                      const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"static-roles/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::AWS::Secrets::updateStaticRole(const Path &name,
                                      const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"static-roles/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::AWS::Secrets::readStaticRole(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"static-roles/" + name}));
}

std::optional<std::string> Vault::AWS::Secrets::listStaticRoles() {
  return HttpConsumer::list(client_, getUrl(Path{"static-roles"}));
}

std::optional<std::string>
Vault::AWS::Secrets::deleteStaticRole(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"static-roles/" + name}));
}

std::optional<std::string>
Vault::AWS::Secrets::readStaticCredentials(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"static-creds/" + name}));
}
