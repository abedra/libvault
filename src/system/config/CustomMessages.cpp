#include "VaultClient.h"
#include "support/Query.h"

std::optional<std::string> Vault::Sys::CustomMessages::list() {
  return HttpConsumer::list(client_, getUrl(Path{}));
}

std::optional<std::string>
Vault::Sys::CustomMessages::list(const Parameters &query) {
  return HttpConsumer::list(client_,
                            helpers::with_query(getUrl(Path{}), query));
}

std::optional<std::string>
Vault::Sys::CustomMessages::create(const Parameters &parameters) {
  // Vault rejects writes to a path ending in a slash.
  return HttpConsumer::post(
      client_, client_.getUrl("/v1/sys/config/ui/custom-messages", Path{}),
      parameters);
}

std::optional<std::string> Vault::Sys::CustomMessages::read(const Path &id) {
  return HttpConsumer::get(client_, getUrl(id));
}

std::optional<std::string>
Vault::Sys::CustomMessages::update(const Path &id,
                                   const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(id), parameters);
}

std::optional<std::string> Vault::Sys::CustomMessages::del(const Path &id) {
  return HttpConsumer::del(client_, getUrl(id));
}

Vault::Url Vault::Sys::CustomMessages::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/config/ui/custom-messages/", path);
}
