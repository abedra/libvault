#include "VaultClient.h"
#include "support/Query.h"

std::optional<std::string>
Vault::Identity::OidcProvider::createProvider(const Path &name,
                                              const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"provider/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Identity::OidcProvider::updateProvider(const Path &name,
                                              const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"provider/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Identity::OidcProvider::readProvider(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"provider/" + name}));
}

std::optional<std::string> Vault::Identity::OidcProvider::listProviders() {
  return HttpConsumer::list(client_, getUrl(Path{"provider"}));
}

std::optional<std::string>
Vault::Identity::OidcProvider::deleteProvider(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"provider/" + name}));
}

std::optional<std::string>
Vault::Identity::OidcProvider::createScope(const Path &name,
                                           const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"scope/" + name}), parameters);
}

std::optional<std::string>
Vault::Identity::OidcProvider::updateScope(const Path &name,
                                           const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"scope/" + name}), parameters);
}

std::optional<std::string>
Vault::Identity::OidcProvider::readScope(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"scope/" + name}));
}

std::optional<std::string> Vault::Identity::OidcProvider::listScopes() {
  return HttpConsumer::list(client_, getUrl(Path{"scope"}));
}

std::optional<std::string>
Vault::Identity::OidcProvider::deleteScope(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"scope/" + name}));
}

std::optional<std::string>
Vault::Identity::OidcProvider::createClient(const Path &name,
                                            const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"client/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Identity::OidcProvider::updateClient(const Path &name,
                                            const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"client/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Identity::OidcProvider::readClient(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"client/" + name}));
}

std::optional<std::string> Vault::Identity::OidcProvider::listClients() {
  return HttpConsumer::list(client_, getUrl(Path{"client"}));
}

std::optional<std::string>
Vault::Identity::OidcProvider::deleteClient(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"client/" + name}));
}

std::optional<std::string>
Vault::Identity::OidcProvider::createAssignment(const Path &name,
                                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"assignment/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Identity::OidcProvider::updateAssignment(const Path &name,
                                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"assignment/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Identity::OidcProvider::readAssignment(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"assignment/" + name}));
}

std::optional<std::string> Vault::Identity::OidcProvider::listAssignments() {
  return HttpConsumer::list(client_, getUrl(Path{"assignment"}));
}

std::optional<std::string>
Vault::Identity::OidcProvider::deleteAssignment(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"assignment/" + name}));
}

std::optional<std::string>
Vault::Identity::OidcProvider::listProviders(const Parameters &query) {
  return HttpConsumer::list(
      client_, helpers::with_query(getUrl(Path{"provider"}), query));
}

std::optional<std::string>
Vault::Identity::OidcProvider::readProviderOpenIdConfiguration(
    const Path &name) {
  return HttpConsumer::get(
      client_,
      getUrl(Path{"provider/" + name + "/.well-known/openid-configuration"}));
}

std::optional<std::string>
Vault::Identity::OidcProvider::readProviderKeys(const Path &name) {
  return HttpConsumer::get(
      client_, getUrl(Path{"provider/" + name + "/.well-known/keys"}));
}

Vault::Url Vault::Identity::OidcProvider::getUrl(const Path &path) {
  return client_.getUrl("/v1/identity/oidc/", path);
}
