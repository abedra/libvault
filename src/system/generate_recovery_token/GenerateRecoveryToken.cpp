#include "VaultClient.h"

std::optional<std::string> Vault::Sys::GenerateRecoveryToken::read() {
  return HttpConsumer::get(client_, getUrl(Path{"attempt"}));
}

std::optional<std::string>
Vault::Sys::GenerateRecoveryToken::start(const Parameters &parameters) {
  return HttpConsumer::put(client_, getUrl(Path{"attempt"}), parameters);
}

std::optional<std::string> Vault::Sys::GenerateRecoveryToken::cancel() {
  return HttpConsumer::del(client_, getUrl(Path{"attempt"}));
}

std::optional<std::string>
Vault::Sys::GenerateRecoveryToken::update(const Parameters &parameters) {
  return HttpConsumer::put(client_, getUrl(Path{"update"}), parameters);
}

Vault::Url Vault::Sys::GenerateRecoveryToken::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/generate-recovery-token/", path);
}
