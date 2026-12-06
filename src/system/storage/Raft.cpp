#include "VaultClient.h"
#include "support/Query.h"

std::optional<std::string>
Vault::Sys::Raft::join(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"join"}), parameters);
}

std::optional<std::string> Vault::Sys::Raft::configuration() {
  return HttpConsumer::get(client_, getUrl(Path{"configuration"}));
}

std::optional<std::string>
Vault::Sys::Raft::removePeer(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"remove-peer"}), parameters);
}

std::optional<std::string> Vault::Sys::Raft::bootstrap() {
  return HttpConsumer::post(client_, getUrl(Path{"bootstrap"}), Parameters{});
}

std::optional<std::string> Vault::Sys::Raft::snapshot() {
  return HttpConsumer::get(client_, getUrl(Path{"snapshot"}));
}

std::optional<std::string>
Vault::Sys::Raft::restoreSnapshot(const std::string &snapshot) {
  return HttpConsumer::postRaw(client_, getUrl(Path{"snapshot"}), snapshot);
}

std::optional<std::string>
Vault::Sys::Raft::forceRestoreSnapshot(const std::string &snapshot) {
  return HttpConsumer::postRaw(client_, getUrl(Path{"snapshot-force"}),
                               snapshot);
}

std::optional<std::string> Vault::Sys::Raft::autopilotState() {
  return HttpConsumer::get(client_, getUrl(Path{"autopilot/state"}));
}

std::optional<std::string> Vault::Sys::Raft::readAutopilotConfiguration() {
  return HttpConsumer::get(client_, getUrl(Path{"autopilot/configuration"}));
}

std::optional<std::string>
Vault::Sys::Raft::configureAutopilot(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"autopilot/configuration"}),
                            parameters);
}

std::optional<std::string> Vault::Sys::Raft::listAutoSnapshotConfigurations() {
  return HttpConsumer::list(client_, getUrl(Path{"snapshot-auto/config"}));
}

std::optional<std::string>
Vault::Sys::Raft::readAutoSnapshotConfiguration(const Path &name) {
  return HttpConsumer::get(client_,
                           getUrl(Path{"snapshot-auto/config/" + name}));
}

std::optional<std::string>
Vault::Sys::Raft::configureAutoSnapshot(const Path &name,
                                        const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"snapshot-auto/config/" + name}), parameters);
}

std::optional<std::string>
Vault::Sys::Raft::deleteAutoSnapshotConfiguration(const Path &name) {
  return HttpConsumer::del(client_,
                           getUrl(Path{"snapshot-auto/config/" + name}));
}

std::optional<std::string>
Vault::Sys::Raft::autoSnapshotStatus(const Path &name) {
  return HttpConsumer::get(client_,
                           getUrl(Path{"snapshot-auto/status/" + name}));
}

std::optional<std::string>
Vault::Sys::Raft::loadAutoSnapshot(const Path &name,
                                   const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"snapshot-auto/snapshot-load/" + name}), parameters);
}

std::optional<std::string>
Vault::Sys::Raft::loadSnapshot(const std::string &snapshot) {
  return HttpConsumer::postRaw(client_, getUrl(Path{"snapshot-load"}),
                               snapshot);
}

std::optional<std::string> Vault::Sys::Raft::listLoadedSnapshots() {
  return HttpConsumer::list(client_, getUrl(Path{"snapshot-load"}));
}

std::optional<std::string>
Vault::Sys::Raft::readLoadedSnapshot(const Path &id) {
  return HttpConsumer::get(client_, getUrl(Path{"snapshot-load/" + id}));
}

std::optional<std::string> Vault::Sys::Raft::unloadSnapshot(const Path &id) {
  return HttpConsumer::del(client_, getUrl(Path{"snapshot-load/" + id}));
}

std::optional<std::string>
Vault::Sys::Raft::unloadSnapshot(const Path &id, const Parameters &query) {
  return HttpConsumer::del(
      client_, helpers::with_query(getUrl(Path{"snapshot-load/" + id}), query));
}

Vault::Url Vault::Sys::Raft::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/storage/raft/", path);
}
