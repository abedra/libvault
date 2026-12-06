#include "VaultClient.h"

std::optional<std::string> Vault::Sys::DefaultAuth::list() {
  return HttpConsumer::list(client_, getUrl(Path{}));
}

std::optional<std::string> Vault::Sys::DefaultAuth::read(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"/" + name}));
}

std::optional<std::string>
Vault::Sys::DefaultAuth::create(const Path &name,
                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"/" + name}), parameters);
}

std::optional<std::string>
Vault::Sys::DefaultAuth::update(const Path &name,
                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"/" + name}), parameters);
}

std::optional<std::string> Vault::Sys::DefaultAuth::del(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"/" + name}));
}

Vault::Url Vault::Sys::DefaultAuth::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/config/ui/login/default-auth", path);
}
