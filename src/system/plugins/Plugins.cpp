#include "VaultClient.h"
#include "support/Query.h"

std::optional<std::string> Vault::Sys::Plugins::list() {
  return HttpConsumer::get(client_, getUrl(Path{}));
}

// Vault lists the plugins of one type with LIST; a GET there fails.
std::optional<std::string> Vault::Sys::Plugins::list(const Path &path) {
  return HttpConsumer::list(client_, getUrl(path));
}

std::optional<std::string>
Vault::Sys::Plugins::reg(const Path &type, const Path &name,
                         const Parameters &parameters) {
  return HttpConsumer::put(client_, getUrl(Path{type + "/" + name}),
                           parameters);
}

std::optional<std::string> Vault::Sys::Plugins::read(const Path &type,
                                                     const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{type + "/" + name}));
}

std::optional<std::string> Vault::Sys::Plugins::del(const Path &type,
                                                    const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{type + "/" + name}));
}

std::optional<std::string> Vault::Sys::Plugins::read(const Path &type,
                                                     const Path &name,
                                                     const Parameters &query) {
  return HttpConsumer::get(
      client_, helpers::with_query(getUrl(Path{type + "/" + name}), query));
}

std::optional<std::string> Vault::Sys::Plugins::del(const Path &type,
                                                    const Path &name,
                                                    const Parameters &query) {
  return HttpConsumer::del(
      client_, helpers::with_query(getUrl(Path{type + "/" + name}), query));
}

Vault::Url Vault::Sys::Plugins::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/plugins/catalog/", path);
}
