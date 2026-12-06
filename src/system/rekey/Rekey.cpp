#include "VaultClient.h"

std::optional<std::string> Vault::Sys::Rekey::read() {
  return HttpConsumer::get(client_, getUrl(Path{"rekey/init"}));
}

std::optional<std::string>
Vault::Sys::Rekey::start(const Parameters &parameters) {
  return HttpConsumer::put(client_, getUrl(Path{"rekey/init"}), parameters);
}

// Vault reads the nonce of the rekey to cancel from the request body.
std::optional<std::string>
Vault::Sys::Rekey::cancel(const Parameters &parameters) {
  return HttpConsumer::del(client_, getUrl(Path{"rekey/init"}), parameters);
}

std::optional<std::string>
Vault::Sys::Rekey::update(const Parameters &parameters) {
  return HttpConsumer::put(client_, getUrl(Path{"rekey/update"}), parameters);
}

std::optional<std::string> Vault::Sys::Rekey::readBackup() {
  return HttpConsumer::get(client_, getUrl(Path{"rekey/backup"}));
}

std::optional<std::string> Vault::Sys::Rekey::deleteBackup() {
  return HttpConsumer::del(client_, getUrl(Path{"rekey/backup"}));
}

std::optional<std::string> Vault::Sys::Rekey::readVerification() {
  return HttpConsumer::get(client_, getUrl(Path{"rekey/verify"}));
}

std::optional<std::string>
Vault::Sys::Rekey::verify(const Parameters &parameters) {
  return HttpConsumer::put(client_, getUrl(Path{"rekey/verify"}), parameters);
}

std::optional<std::string> Vault::Sys::Rekey::cancelVerification() {
  return HttpConsumer::del(client_, getUrl(Path{"rekey/verify"}));
}

Vault::Url Vault::Sys::Rekey::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/", path);
}
