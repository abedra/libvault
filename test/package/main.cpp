#ifdef LIBVAULT_INCLUDE_PREFIX
#include <libvault/VaultClient.h>
#else
#include <VaultClient.h>
#endif

#include <iostream>

int main() {
  auto config = Vault::ConfigBuilder().build();
  auto strategy = Vault::TokenStrategy{Vault::Token{"token"}};
  auto client = Vault::Client{config, strategy};

  std::cout << client.getUrl("/v1/", Vault::Path{"sys/health"}) << '\n';
  return client.is_authenticated() ? 0 : 1;
}
