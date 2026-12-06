#include "VaultClient.h"

std::optional<std::string> Vault::Sys::ManagedKeys::list(const Path &type) {
  return HttpConsumer::list(client_, getUrl(type));
}

std::optional<std::string> Vault::Sys::ManagedKeys::read(const Path &type,
                                                         const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{type + "/" + name}));
}

std::optional<std::string>
Vault::Sys::ManagedKeys::create(const Path &type, const Path &name,
                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{type + "/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::ManagedKeys::update(const Path &type, const Path &name,
                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{type + "/" + name}),
                            parameters);
}

std::optional<std::string> Vault::Sys::ManagedKeys::del(const Path &type,
                                                        const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{type + "/" + name}));
}

std::optional<std::string>
Vault::Sys::ManagedKeys::testSign(const Path &type, const Path &name,
                                  const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{type + "/" + name + "/test/sign"}), parameters);
}

Vault::Url Vault::Sys::ManagedKeys::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/managed-keys/", path);
}
