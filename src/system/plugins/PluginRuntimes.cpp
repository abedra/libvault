#include "VaultClient.h"
#include "support/Query.h"

std::optional<std::string> Vault::Sys::PluginRuntimes::list(const Path &type) {
  return HttpConsumer::list(
      client_, helpers::with_query(getUrl(Path{}), {{"type", type.value()}}));
}

std::optional<std::string>
Vault::Sys::PluginRuntimes::reg(const Path &type, const Path &name,
                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"/" + type + "/" + name}),
                            parameters);
}

std::optional<std::string> Vault::Sys::PluginRuntimes::read(const Path &type,
                                                            const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"/" + type + "/" + name}));
}

std::optional<std::string> Vault::Sys::PluginRuntimes::del(const Path &type,
                                                           const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"/" + type + "/" + name}));
}

Vault::Url Vault::Sys::PluginRuntimes::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/plugins/runtimes/catalog", path);
}
