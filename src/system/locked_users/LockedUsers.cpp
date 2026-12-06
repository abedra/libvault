#include "VaultClient.h"
#include "support/Query.h"

std::optional<std::string> Vault::Sys::LockedUsers::read() {
  return HttpConsumer::get(client_, getUrl(Path{}));
}

std::optional<std::string>
Vault::Sys::LockedUsers::read(const Parameters &query) {
  return HttpConsumer::get(client_, helpers::with_query(getUrl(Path{}), query));
}

std::optional<std::string>
Vault::Sys::LockedUsers::unlock(const Path &mountAccessor,
                                const Path &aliasIdentifier) {
  return HttpConsumer::post(
      client_, getUrl(Path{"/" + mountAccessor + "/unlock/" + aliasIdentifier}),
      Parameters{});
}

Vault::Url Vault::Sys::LockedUsers::getUrl(const Path &path) {
  return client_.getUrl("/v1/sys/locked-users", path);
}
