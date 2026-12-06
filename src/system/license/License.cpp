#include "VaultClient.h"

std::optional<std::string> Vault::Sys::License::status() {
  return HttpConsumer::get(client_, getUrl(Path{"/status"}));
}

Vault::Url Vault::Sys::License::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/license", path);
}
