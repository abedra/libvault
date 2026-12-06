#include "VaultClient.h"

std::optional<std::string> Vault::Sys::Quotas::readConfiguration() {
  return HttpConsumer::get(client_, getUrl(Path{"config"}));
}

std::optional<std::string>
Vault::Sys::Quotas::configure(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"config"}), parameters);
}

std::optional<std::string> Vault::Sys::Quotas::listRateLimits() {
  return HttpConsumer::list(client_, getUrl(Path{"rate-limit"}));
}

std::optional<std::string> Vault::Sys::Quotas::readRateLimit(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"rate-limit/" + name}));
}

std::optional<std::string>
Vault::Sys::Quotas::createRateLimit(const Path &name,
                                    const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"rate-limit/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Quotas::updateRateLimit(const Path &name,
                                    const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"rate-limit/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Quotas::deleteRateLimit(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"rate-limit/" + name}));
}

std::optional<std::string> Vault::Sys::Quotas::listLeaseCounts() {
  return HttpConsumer::list(client_, getUrl(Path{"lease-count"}));
}

std::optional<std::string>
Vault::Sys::Quotas::readLeaseCount(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"lease-count/" + name}));
}

std::optional<std::string>
Vault::Sys::Quotas::createLeaseCount(const Path &name,
                                     const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"lease-count/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Quotas::updateLeaseCount(const Path &name,
                                     const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"lease-count/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::Sys::Quotas::deleteLeaseCount(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"lease-count/" + name}));
}

Vault::Url Vault::Sys::Quotas::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/quotas/", path);
}
