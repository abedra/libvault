#include "VaultClient.h"

std::optional<std::string> Vault::Sys::Replication::status() {
  return HttpConsumer::get(client_, getUrl(Path{"status"}));
}

std::optional<std::string> Vault::Sys::Replication::recover() {
  return HttpConsumer::post(client_, getUrl(Path{"recover"}), Parameters{});
}

std::optional<std::string>
Vault::Sys::Replication::reindex(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"reindex"}), parameters);
}

std::optional<std::string> Vault::Sys::Replication::merkleCheck() {
  return HttpConsumer::post(client_, getUrl(Path{"merkle-check"}),
                            Parameters{});
}

Vault::Url Vault::Sys::Replication::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/replication/", path);
}

std::optional<std::string> Vault::Sys::Replication::Dr::status() {
  return HttpConsumer::get(client_, getUrl(Path{"status"}));
}

std::optional<std::string>
Vault::Sys::Replication::Dr::enablePrimary(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"primary/enable"}),
                            parameters);
}

std::optional<std::string> Vault::Sys::Replication::Dr::demotePrimary() {
  return HttpConsumer::post(client_, getUrl(Path{"primary/demote"}),
                            Parameters{});
}

std::optional<std::string> Vault::Sys::Replication::Dr::disablePrimary() {
  return HttpConsumer::post(client_, getUrl(Path{"primary/disable"}),
                            Parameters{});
}

std::optional<std::string> Vault::Sys::Replication::Dr::generateSecondaryToken(
    const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"primary/secondary-token"}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Dr::revokeSecondary(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"primary/revoke-secondary"}),
                            parameters);
}

std::optional<std::string> Vault::Sys::Replication::Dr::generatePublicKey() {
  return HttpConsumer::post(
      client_, getUrl(Path{"secondary/generate-public-key"}), Parameters{});
}

std::optional<std::string>
Vault::Sys::Replication::Dr::enableSecondary(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"secondary/enable"}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Dr::promoteSecondary(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"secondary/promote"}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Dr::updatePrimary(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"secondary/update-primary"}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Dr::disableSecondary(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"secondary/disable"}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Dr::readOperationTokenAttempt() {
  return HttpConsumer::get(
      client_, getUrl(Path{"secondary/generate-operation-token/attempt"}));
}

std::optional<std::string>
Vault::Sys::Replication::Dr::startOperationTokenAttempt(
    const Parameters &parameters) {
  return HttpConsumer::put(
      client_, getUrl(Path{"secondary/generate-operation-token/attempt"}),
      parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Dr::cancelOperationTokenAttempt() {
  return HttpConsumer::del(
      client_, getUrl(Path{"secondary/generate-operation-token/attempt"}));
}

std::optional<std::string> Vault::Sys::Replication::Dr::updateOperationToken(
    const Parameters &parameters) {
  return HttpConsumer::put(
      client_, getUrl(Path{"secondary/generate-operation-token/update"}),
      parameters);
}

std::optional<std::string> Vault::Sys::Replication::Dr::deleteOperationToken(
    const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"secondary/operation-token/delete"}), parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Dr::reindexSecondary(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"secondary/reindex"}),
                            parameters);
}

std::optional<std::string> Vault::Sys::Replication::Dr::merkleCheckSecondary(
    const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"secondary/merkle-check"}),
                            parameters);
}

Vault::Url Vault::Sys::Replication::Dr::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/replication/dr/", path);
}

std::optional<std::string> Vault::Sys::Replication::Performance::status() {
  return HttpConsumer::get(client_, getUrl(Path{"status"}));
}

std::optional<std::string> Vault::Sys::Replication::Performance::enablePrimary(
    const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"primary/enable"}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Performance::demotePrimary() {
  return HttpConsumer::post(client_, getUrl(Path{"primary/demote"}),
                            Parameters{});
}

std::optional<std::string>
Vault::Sys::Replication::Performance::disablePrimary() {
  return HttpConsumer::post(client_, getUrl(Path{"primary/disable"}),
                            Parameters{});
}

std::optional<std::string>
Vault::Sys::Replication::Performance::generateSecondaryToken(
    const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"primary/secondary-token"}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Performance::revokeSecondary(
    const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"primary/revoke-secondary"}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Performance::generatePublicKey() {
  return HttpConsumer::post(
      client_, getUrl(Path{"secondary/generate-public-key"}), Parameters{});
}

std::optional<std::string>
Vault::Sys::Replication::Performance::enableSecondary(
    const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"secondary/enable"}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Performance::promoteSecondary(
    const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"secondary/promote"}),
                            parameters);
}

std::optional<std::string> Vault::Sys::Replication::Performance::updatePrimary(
    const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"secondary/update-primary"}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Performance::createPathsFilter(
    const Path &id, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"primary/paths-filter/" + id}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Replication::Performance::readPathsFilter(const Path &id) {
  return HttpConsumer::get(client_, getUrl(Path{"primary/paths-filter/" + id}));
}

std::optional<std::string>
Vault::Sys::Replication::Performance::deletePathsFilter(const Path &id) {
  return HttpConsumer::del(client_, getUrl(Path{"primary/paths-filter/" + id}));
}

std::optional<std::string>
Vault::Sys::Replication::Performance::readPrimaryDynamicFilter(const Path &id) {
  return HttpConsumer::get(client_,
                           getUrl(Path{"primary/dynamic-filter/" + id}));
}

std::optional<std::string>
Vault::Sys::Replication::Performance::readSecondaryDynamicFilter(
    const Path &id) {
  return HttpConsumer::get(client_,
                           getUrl(Path{"secondary/dynamic-filter/" + id}));
}

std::optional<std::string>
Vault::Sys::Replication::Performance::disableSecondary() {
  return HttpConsumer::post(client_, getUrl(Path{"secondary/disable"}),
                            Parameters{});
}

Vault::Url Vault::Sys::Replication::Performance::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/replication/performance/", path);
}
