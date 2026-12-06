#include "VaultClient.h"

std::optional<std::string> Vault::Sys::Loggers::read() {
  return HttpConsumer::get(client_, getUrl(Path{}));
}

std::optional<std::string> Vault::Sys::Loggers::read(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"/" + name}));
}

std::optional<std::string>
Vault::Sys::Loggers::update(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{}), parameters);
}

std::optional<std::string>
Vault::Sys::Loggers::update(const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"/" + name}), parameters);
}

std::optional<std::string> Vault::Sys::Loggers::revert() {
  return HttpConsumer::del(client_, getUrl(Path{}));
}

std::optional<std::string> Vault::Sys::Loggers::revert(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"/" + name}));
}

Vault::Url Vault::Sys::Loggers::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/loggers", path);
}
