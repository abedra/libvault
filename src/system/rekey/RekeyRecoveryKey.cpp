#include "VaultClient.h"

std::optional<std::string> Vault::Sys::RekeyRecoveryKey::read() {
  return HttpConsumer::get(client_, getUrl(Path{"rekey-recovery-key/init"}));
}

std::optional<std::string>
Vault::Sys::RekeyRecoveryKey::start(const Parameters &parameters) {
  return HttpConsumer::put(client_, getUrl(Path{"rekey-recovery-key/init"}),
                           parameters);
}

// Vault reads the nonce of the rekey to cancel from the request body.
std::optional<std::string>
Vault::Sys::RekeyRecoveryKey::cancel(const Parameters &parameters) {
  return HttpConsumer::del(client_, getUrl(Path{"rekey-recovery-key/init"}),
                           parameters);
}

std::optional<std::string>
Vault::Sys::RekeyRecoveryKey::update(const Parameters &parameters) {
  return HttpConsumer::put(client_, getUrl(Path{"rekey-recovery-key/update"}),
                           parameters);
}

// The recovery key backup lives under /sys/rekey, not /sys/rekey-recovery-key.
std::optional<std::string> Vault::Sys::RekeyRecoveryKey::readBackup() {
  return HttpConsumer::get(client_, getUrl(Path{"rekey/recovery-key-backup"}));
}

std::optional<std::string> Vault::Sys::RekeyRecoveryKey::deleteBackup() {
  return HttpConsumer::del(client_, getUrl(Path{"rekey/recovery-key-backup"}));
}

std::optional<std::string> Vault::Sys::RekeyRecoveryKey::readVerification() {
  return HttpConsumer::get(client_, getUrl(Path{"rekey-recovery-key/verify"}));
}

std::optional<std::string>
Vault::Sys::RekeyRecoveryKey::verify(const Parameters &parameters) {
  return HttpConsumer::put(client_, getUrl(Path{"rekey-recovery-key/verify"}),
                           parameters);
}

std::optional<std::string> Vault::Sys::RekeyRecoveryKey::cancelVerification() {
  return HttpConsumer::del(client_, getUrl(Path{"rekey-recovery-key/verify"}));
}

Vault::Url Vault::Sys::RekeyRecoveryKey::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/", path);
}
