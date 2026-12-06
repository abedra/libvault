#include "VaultClient.h"

std::optional<std::string>
Vault::Sys::Policies::Rotation::read(const Path &path) {
  return HttpConsumer::get(client_, getUrl(path));
}

std::optional<std::string>
Vault::Sys::Policies::Rotation::create(const Path &path,
                                       const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(path), parameters);
}

std::optional<std::string>
Vault::Sys::Policies::Rotation::update(const Path &path,
                                       const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(path), parameters);
}

std::optional<std::string>
Vault::Sys::Policies::Rotation::del(const Path &path) {
  return HttpConsumer::del(client_, getUrl(path));
}

Vault::Url Vault::Sys::Policies::Rotation::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/policies/rotation/", path);
}
