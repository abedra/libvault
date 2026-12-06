#include "VaultClient.h"

std::optional<std::string> Vault::Sys::OAuthResourceServer::list() {
  return HttpConsumer::list(client_,
                            getUrl(Path{"config/oauth-resource-server"}));
}

std::optional<std::string>
Vault::Sys::OAuthResourceServer::read(const Path &name) {
  return HttpConsumer::get(
      client_, getUrl(Path{"config/oauth-resource-server/" + name}));
}

std::optional<std::string>
Vault::Sys::OAuthResourceServer::readById(const Path &configId) {
  return HttpConsumer::get(
      client_, getUrl(Path{"config/oauth-resource-server/id/" + configId}));
}

std::optional<std::string>
Vault::Sys::OAuthResourceServer::create(const Path &name,
                                        const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"config/oauth-resource-server/" + name}),
      parameters);
}

std::optional<std::string>
Vault::Sys::OAuthResourceServer::update(const Path &name,
                                        const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"config/oauth-resource-server/" + name}),
      parameters);
}

std::optional<std::string>
Vault::Sys::OAuthResourceServer::del(const Path &name) {
  return HttpConsumer::del(
      client_, getUrl(Path{"config/oauth-resource-server/" + name}));
}

std::optional<std::string>
Vault::Sys::OAuthResourceServer::listAuthorizationDetailsTypes() {
  return HttpConsumer::list(
      client_,
      getUrl(Path{"oauth-resource-server/authorization-details-types"}));
}

std::optional<std::string>
Vault::Sys::OAuthResourceServer::readAuthorizationDetailsTypes() {
  return HttpConsumer::get(
      client_,
      getUrl(Path{"oauth-resource-server/authorization-details-types"}));
}

std::optional<std::string>
Vault::Sys::OAuthResourceServer::readAuthorizationDetailsType(
    const Path &type) {
  return HttpConsumer::get(
      client_,
      getUrl(
          Path{"oauth-resource-server/authorization-details-types/" + type}));
}

std::optional<std::string>
Vault::Sys::OAuthResourceServer::readAuthorizationDetailsTypeSchema(
    const Path &type) {
  return HttpConsumer::get(
      client_,
      getUrl(Path{"oauth-resource-server/authorization-details-types/" + type +
                  "/schema"}));
}

std::optional<std::string>
Vault::Sys::OAuthResourceServer::readProtectedResourceMetadata() {
  return HttpConsumer::get(
      client_,
      getUrl(Path{"oauth-resource-server/protected-resource-metadata"}));
}

Vault::Url Vault::Sys::OAuthResourceServer::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/", path);
}
