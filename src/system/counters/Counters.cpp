#include "VaultClient.h"
#include "support/Query.h"

std::optional<std::string> Vault::Sys::Counters::entities() {
  return HttpConsumer::get(client_, getUrl(Path{"entities"}));
}

std::optional<std::string> Vault::Sys::Counters::requests() {
  return HttpConsumer::get(client_, getUrl(Path{"requests"}));
}

std::optional<std::string> Vault::Sys::Counters::tokens() {
  return HttpConsumer::get(client_, getUrl(Path{"tokens"}));
}

std::optional<std::string> Vault::Sys::Counters::activity() {
  return HttpConsumer::get(client_, getUrl(Path{"activity"}));
}

std::optional<std::string>
Vault::Sys::Counters::activity(const Parameters &query) {
  return HttpConsumer::get(
      client_, helpers::with_query(getUrl(Path{"activity"}), query));
}

std::optional<std::string> Vault::Sys::Counters::activityMonthly() {
  return HttpConsumer::get(client_, getUrl(Path{"activity/monthly"}));
}

std::optional<std::string>
Vault::Sys::Counters::activityCumulative(const Parameters &query) {
  return HttpConsumer::get(
      client_, helpers::with_query(getUrl(Path{"activity/cumulative"}), query));
}

std::optional<std::string>
Vault::Sys::Counters::exportActivity(const Parameters &query) {
  return HttpConsumer::get(
      client_, helpers::with_query(getUrl(Path{"activity/export"}), query));
}

std::optional<std::string> Vault::Sys::Counters::readConfiguration() {
  return HttpConsumer::get(client_, getUrl(Path{"config"}));
}

std::optional<std::string>
Vault::Sys::Counters::configure(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"config"}), parameters);
}

Vault::Url Vault::Sys::Counters::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/internal/counters/", path);
}
