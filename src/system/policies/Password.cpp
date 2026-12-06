#include "VaultClient.h"

std::optional<std::string> Vault::Sys::Policies::Password::list() {
  return Policies::list(client_, getUrl(Path{}));
}

std::optional<std::string>
Vault::Sys::Policies::Password::read(const Path &path) {
  return Policies::read(client_, getUrl(path));
}

std::optional<std::string>
Vault::Sys::Policies::Password::create(const Path &path,
                                       const Parameters &parameters) {
  return Policies::create(client_, getUrl(path), parameters);
}

std::optional<std::string>
Vault::Sys::Policies::Password::update(const Path &path,
                                       const Parameters &parameters) {
  return Policies::update(client_, getUrl(path), parameters);
}

std::optional<std::string>
Vault::Sys::Policies::Password::del(const Path &path) {
  return Policies::del(client_, getUrl(path));
}

std::optional<std::string>
Vault::Sys::Policies::Password::generate(const Path &path) {
  return HttpConsumer::get(client_, getUrl(Path{path + "/generate"}));
}

Vault::Url Vault::Sys::Policies::Password::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/policies/password/", path);
}
