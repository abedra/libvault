#pragma once
#include "VaultClient.h"
#include <string>
#include <string_view>

namespace helpers {

// The base URL path of a secrets engine mount, "/v1/<mount>/". Leading and
// trailing slashes on the mount are ignored, so "kv", "/kv" and "kv/" are the
// same mount.
inline std::string mount_url(const Vault::SecretMount &mount) {
  std::string_view name = mount.value();
  while (!name.empty() && name.front() == '/') {
    name.remove_prefix(1);
  }
  while (!name.empty() && name.back() == '/') {
    name.remove_suffix(1);
  }
  return "/v1/" + std::string(name) + "/";
}

} // namespace helpers
