#include "VaultClient.h"

std::optional<std::string> Vault::Sys::Cors::read() {
  return HttpConsumer::get(client_, getUrl());
}

std::optional<std::string>
Vault::Sys::Cors::configure(const Parameters &parameters) {
  return HttpConsumer::put(client_, getUrl(), parameters);
}

std::optional<std::string> Vault::Sys::Cors::del() {
  return HttpConsumer::del(client_, getUrl());
}

// Deprecated overloads.
std::optional<std::string>
Vault::Sys::Cors::read([[maybe_unused]] const Path &path) {
  return read();
}

std::optional<std::string>
Vault::Sys::Cors::configure([[maybe_unused]] const Path &path,
                            const Parameters &parameters) {
  return configure(parameters);
}

std::optional<std::string>
Vault::Sys::Cors::del([[maybe_unused]] const Path &path) {
  return del();
}

Vault::Url Vault::Sys::Cors::getUrl() {
  return client_.getUrl("/v1/sys/config/cors", Path{});
}
