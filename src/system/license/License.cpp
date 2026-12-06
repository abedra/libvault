#include "VaultClient.h"

std::optional<std::string> Vault::Sys::License::status() {
  return HttpConsumer::get(client_, getUrl(Path{"/status"}));
}

std::optional<std::string> Vault::Sys::License::read() {
  return HttpConsumer::get(client_, getUrl(Path{}));
}

std::optional<std::string>
Vault::Sys::License::install(const Parameters &parameters) {
  return HttpConsumer::put(client_, getUrl(Path{}), parameters);
}

Vault::Url Vault::Sys::License::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/license", path);
}
