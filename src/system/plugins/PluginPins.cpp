#include "VaultClient.h"

std::optional<std::string> Vault::Sys::PluginPins::list() {
  return HttpConsumer::get(client_, getUrl(Path{}));
}

std::optional<std::string> Vault::Sys::PluginPins::read(const Path &type,
                                                        const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"/" + type + "/" + name}));
}

std::optional<std::string>
Vault::Sys::PluginPins::create(const Path &type, const Path &name,
                               const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"/" + type + "/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::PluginPins::update(const Path &type, const Path &name,
                               const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"/" + type + "/" + name}),
                            parameters);
}

std::optional<std::string> Vault::Sys::PluginPins::del(const Path &type,
                                                       const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"/" + type + "/" + name}));
}

Vault::Url Vault::Sys::PluginPins::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/plugins/pins", path);
}
