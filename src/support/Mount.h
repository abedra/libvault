#pragma once

#include "VaultClient.h"

#include <string>
#include <string_view>

namespace helpers {

inline std::string_view trim_mount(std::string_view name) {
  while (!name.empty() && name.front() == '/') {
    name.remove_prefix(1);
  }
  while (!name.empty() && name.back() == '/') {
    name.remove_suffix(1);
  }
  return name;
}

// "/v1/<mount>/" for a secrets engine, ignoring slashes around the mount.
inline std::string mount_url(const Vault::SecretMount &mount) {
  return "/v1/" + std::string(trim_mount(mount.value())) + "/";
}

// "/v1/auth/<mount>/" for an auth method, ignoring slashes around the mount.
inline std::string auth_mount_url(const Vault::Path &mount) {
  return "/v1/auth/" + std::string(trim_mount(mount.value())) + "/";
}

} // namespace helpers
