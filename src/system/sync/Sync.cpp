#include "VaultClient.h"
#include "support/Query.h"

std::optional<std::string>
Vault::Sys::Sync::configure(const Parameters &parameters) {
  return HttpConsumer::patch(client_, getUrl(Path{"config"}), parameters);
}

std::optional<std::string> Vault::Sys::Sync::listDestinations() {
  return HttpConsumer::list(client_, getUrl(Path{"destinations"}));
}

std::optional<std::string>
Vault::Sys::Sync::listDestinations(const Path &type) {
  return HttpConsumer::list(client_, getUrl(Path{"destinations/" + type}));
}

std::optional<std::string> Vault::Sys::Sync::readDestination(const Path &type,
                                                             const Path &name) {
  return HttpConsumer::get(client_,
                           getUrl(Path{"destinations/" + type + "/" + name}));
}

std::optional<std::string>
Vault::Sys::Sync::createDestination(const Path &type, const Path &name,
                                    const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"destinations/" + type + "/" + name}), parameters);
}

std::optional<std::string>
Vault::Sys::Sync::deleteDestination(const Path &type, const Path &name) {
  return HttpConsumer::del(client_,
                           getUrl(Path{"destinations/" + type + "/" + name}));
}

std::optional<std::string>
Vault::Sys::Sync::deleteDestination(const Path &type, const Path &name,
                                    const Parameters &query) {
  return HttpConsumer::del(
      client_, helpers::with_query(
                   getUrl(Path{"destinations/" + type + "/" + name}), query));
}

std::optional<std::string>
Vault::Sys::Sync::readDestinationAssociations(const Path &type,
                                              const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"destinations/" + type + "/" +
                                                name + "/associations"}));
}

std::optional<std::string>
Vault::Sys::Sync::setAssociation(const Path &type, const Path &name,
                                 const Parameters &parameters) {
  return HttpConsumer::post(
      client_,
      getUrl(Path{"destinations/" + type + "/" + name + "/associations/set"}),
      parameters);
}

std::optional<std::string>
Vault::Sys::Sync::removeAssociation(const Path &type, const Path &name,
                                    const Parameters &parameters) {
  return HttpConsumer::post(client_,
                            getUrl(Path{"destinations/" + type + "/" + name +
                                        "/associations/remove"}),
                            parameters);
}

std::optional<std::string> Vault::Sys::Sync::listAssociations() {
  return HttpConsumer::list(client_, getUrl(Path{"associations"}));
}

std::optional<std::string>
Vault::Sys::Sync::readAssociations(const Path &mount, const Path &secretName) {
  return HttpConsumer::get(
      client_, getUrl(Path{"associations/" + mount + "/" + secretName}));
}

std::optional<std::string>
Vault::Sys::Sync::readAssociatedDestinations(const Parameters &query) {
  return HttpConsumer::get(
      client_,
      helpers::with_query(getUrl(Path{"associations/destinations"}), query));
}

std::optional<std::string>
Vault::Sys::Sync::createGithubApp(const Path &name,
                                  const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"github-apps/" + name}),
                            parameters);
}

std::optional<std::string> Vault::Sys::Sync::readGithubApp(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"github-apps/" + name}));
}

std::optional<std::string> Vault::Sys::Sync::deleteGithubApp(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"github-apps/" + name}));
}

Vault::Url Vault::Sys::Sync::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/sync/", path);
}
