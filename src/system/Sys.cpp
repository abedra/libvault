#include "VaultClient.h"
#include "support/Query.h"
#include <iostream>

std::optional<std::string> Vault::Sys::health() {
  return Vault::HttpConsumer::get(client_, getUrl(Path{"health"}));
}

std::optional<std::string> Vault::Sys::health(const Url &leader) {
  return HttpConsumer::get(client_, Url{leader + "/v1/sys/health"});
}

std::optional<std::string> Vault::Sys::leader() {
  return HttpConsumer::get(client_, getUrl(Path("leader")));
}

std::optional<std::string> Vault::Sys::wrap(const Parameters &parameters,
                                            const TTL &ttl) {
  return HttpConsumer::post(client_, getUrl(Path{"wrapping/wrap"}), parameters,
                            [&](curl_slist *chunk) {
                              return curl_slist_append(
                                  chunk, ("X-Vault-Wrap-TTL: " + ttl).c_str());
                            });
}

std::optional<std::string> Vault::Sys::unwrap(const Token &token) {
  auto response = client_.getHttpClient().post(
      getUrl(Path{"wrapping/unwrap"}), token, client_.getNamespace(), "");

  if (HttpClient::is_success(response)) {
    return {response.value().body.value()};
  }

  if (response) {
    client_.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string> Vault::Sys::lookup(const Token &token) {
  return HttpConsumer::post(client_, getUrl(Path{"wrapping/lookup"}),
                            Parameters({{"token", token.value()}}));
}

std::optional<std::string> Vault::Sys::rewrap(const Token &token) {
  return HttpConsumer::post(client_, getUrl(Path{"wrapping/rewrap"}),
                            Parameters({{"token", token.value()}}));
}

std::optional<std::string> Vault::Sys::auditHash(const Path &path,
                                                 const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"audit-hash/" + path}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::capabilities(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"capabilities"}), parameters);
}

std::optional<std::string>
Vault::Sys::capabilitiesAccessor(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"capabilities-accessor"}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::capabilitiesSelf(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"capabilities-self"}),
                            parameters);
}

std::optional<std::string> Vault::Sys::state() {
  return HttpConsumer::get(client_, getUrl(Path{"config/state/sanitized"}));
}

std::optional<std::string> Vault::Sys::hostInfo() {
  return HttpConsumer::get(client_, getUrl(Path{"host-info"}));
}

std::optional<std::string> Vault::Sys::keyStatus() {
  return HttpConsumer::get(client_, getUrl(Path{"key-status"}));
}

std::optional<std::string> Vault::Sys::metrics() {
  return HttpConsumer::get(client_, getUrl(Path{"metrics"}));
}

std::optional<std::string>
Vault::Sys::reloadPlugin(const Parameters &parameters) {
  return HttpConsumer::put(client_, getUrl(Path{"plugins/reload/backend"}),
                           parameters);
}

std::optional<std::string> Vault::Sys::remount(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"remount"}), parameters);
}

std::optional<std::string> Vault::Sys::rotate() {
  return HttpConsumer::put(client_, getUrl(Path{"rotate"}), Parameters{});
}

std::optional<std::string> Vault::Sys::seal() {
  return HttpConsumer::put(client_, getUrl(Path{"seal"}), Parameters{});
}

std::optional<std::string> Vault::Sys::sealStatus() {
  return HttpConsumer::unauthenticated_get(client_,
                                           getUrl(Path{"seal-status"}));
}

std::optional<std::string> Vault::Sys::stepDown() {
  return HttpConsumer::put(client_, getUrl(Path{"step-down"}), Parameters{});
}

std::optional<std::string> Vault::Sys::unseal(const Parameters &parameters) {
  return HttpConsumer::unauthenticated_post(client_, getUrl(Path{"unseal"}),
                                            parameters);
}

std::optional<std::string> Vault::Sys::openApi() {
  return HttpConsumer::get(client_, getUrl(Path{"internal/specs/openapi"}));
}

std::optional<std::string> Vault::Sys::haStatus() {
  return HttpConsumer::get(client_, getUrl(Path{"ha-status"}));
}

std::optional<std::string> Vault::Sys::versionHistory() {
  return HttpConsumer::list(client_, getUrl(Path{"version-history"}));
}

std::optional<std::string> Vault::Sys::sealBackendStatus() {
  return HttpConsumer::unauthenticated_get(client_,
                                           getUrl(Path{"seal-backend-status"}));
}

std::optional<std::string> Vault::Sys::inFlightRequests() {
  return HttpConsumer::get(client_, getUrl(Path{"in-flight-req"}));
}

std::optional<std::string> Vault::Sys::experiments() {
  return HttpConsumer::get(client_, getUrl(Path{"experiments"}));
}

std::optional<std::string> Vault::Sys::resultantAcl() {
  return HttpConsumer::get(client_, getUrl(Path{"internal/ui/resultant-acl"}));
}

std::optional<std::string> Vault::Sys::reload(const Path &subsystem) {
  return HttpConsumer::post(client_, getUrl(Path{"config/reload/" + subsystem}),
                            Parameters{});
}

std::optional<std::string>
Vault::Sys::reloadPlugin(const Path &type, const Path &name,
                         const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"plugins/reload/" + type + "/" + name}), parameters);
}

std::optional<std::string>
Vault::Sys::decodeToken(const Parameters &parameters) {
  return HttpConsumer::unauthenticated_post(
      client_, getUrl(Path{"decode-token"}), parameters);
}

std::optional<std::string> Vault::Sys::readRotationConfiguration() {
  return HttpConsumer::get(client_, getUrl(Path{"rotate/config"}));
}

std::optional<std::string>
Vault::Sys::configureRotation(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"rotate/config"}), parameters);
}

std::optional<std::string> Vault::Sys::rotationOrphans() {
  return HttpConsumer::get(client_, getUrl(Path{"rotation/orphans"}));
}

std::optional<std::string> Vault::Sys::utilizationReport() {
  return HttpConsumer::get(client_, getUrl(Path{"utilization-report"}));
}

std::optional<std::string> Vault::Sys::listWellKnown() {
  return HttpConsumer::list(client_, getUrl(Path{"well-known"}));
}

std::optional<std::string> Vault::Sys::readWellKnown(const Path &label) {
  return HttpConsumer::get(client_, getUrl(Path{"well-known/" + label}));
}

// The docs call this unauthenticated, but Vault 2.2 answers 403 without a
// token.
std::optional<std::string> Vault::Sys::activationFlags() {
  return HttpConsumer::get(client_, getUrl(Path{"activation-flags"}));
}

std::optional<std::string> Vault::Sys::activateFeature(const Path &feature) {
  return HttpConsumer::put(
      client_, getUrl(Path{"activation-flags/" + feature + "/activate"}),
      Parameters{});
}

std::optional<std::string> Vault::Sys::readGroupPolicyApplication() {
  return HttpConsumer::get(client_,
                           getUrl(Path{"config/group-policy-application"}));
}

std::optional<std::string>
Vault::Sys::configureGroupPolicyApplication(const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"config/group-policy-application"}), parameters);
}

std::optional<std::string> Vault::Sys::uiAuthenticatedMessages() {
  return HttpConsumer::get(client_,
                           getUrl(Path{"internal/ui/authenticated-messages"}));
}

std::optional<std::string> Vault::Sys::uiUnauthenticatedMessages() {
  return HttpConsumer::unauthenticated_get(
      client_, getUrl(Path{"internal/ui/unauthenticated-messages"}));
}

std::optional<std::string> Vault::Sys::uiFeatureFlags() {
  return HttpConsumer::unauthenticated_get(
      client_, getUrl(Path{"internal/ui/feature-flags"}));
}

std::optional<std::string> Vault::Sys::uiNamespaces() {
  return HttpConsumer::get(client_, getUrl(Path{"internal/ui/namespaces"}));
}

std::optional<std::string> Vault::Sys::uiDefaultAuthMethods() {
  return HttpConsumer::get(client_,
                           getUrl(Path{"internal/ui/default-auth-methods"}));
}

bool Vault::Sys::monitor(const StreamCallback &callback) {
  return HttpConsumer::stream(client_, getUrl(Path{"monitor"}), callback);
}

bool Vault::Sys::monitor(const Parameters &query,
                         const StreamCallback &callback) {
  return HttpConsumer::stream(
      client_, helpers::with_query(getUrl(Path{"monitor"}), query), callback);
}

Vault::Url Vault::Sys::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/", path);
}
