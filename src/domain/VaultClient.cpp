#include "VaultClient.h"
#include "support/UrlEncode.h"
#include <utility>

Vault::Client::Client(Vault::Config &config, OwnedStrategy owned,
                      AuthenticationStrategy *borrowed, HttpClient httpClient)
    : debug_(config.getDebug()), tls_(config.getTls()), host_(config.getHost()),
      port_(config.getPort()), namespace_(config.getNamespace()),
      httpClient_(std::move(httpClient)), ownedStrategy_(std::move(owned)),
      authStrategy_(ownedStrategy_.get() ? *ownedStrategy_.get() : *borrowed),
      caBundle_(config.getCaBundle()) {
  if (auto result = authStrategy_.authenticate(*this)) {
    token_ = result.value().token;
  }
}

Vault::Client::Client(Vault::Config &config,
                      AuthenticationStrategy &authStrategy)
    : Client(config, OwnedStrategy{}, &authStrategy, HttpClient(config)) {}

Vault::Client::Client(Vault::Config &config,
                      AuthenticationStrategy &authStrategy,
                      HttpErrorCallback httpErrorCallback,
                      ResponseErrorCallback responseErrorCallback)
    : Client(config, OwnedStrategy{}, &authStrategy,
             HttpClient(config, std::move(httpErrorCallback),
                        std::move(responseErrorCallback))) {}

// Copies take their own copy of an owned strategy, or refer to the same
// caller-owned one. They do not authenticate again.
Vault::Client::Client(const Vault::Client &other)
    : debug_(other.debug_), tls_(other.tls_), host_(other.host_),
      port_(other.port_), token_(other.token_), namespace_(other.namespace_),
      httpClient_(other.httpClient_), ownedStrategy_(other.ownedStrategy_),
      authStrategy_(ownedStrategy_.get() ? *ownedStrategy_.get()
                                         : other.authStrategy_),
      caBundle_(other.caBundle_) {}

Vault::Client::Client(const Vault::Client &other, Vault::Token token)
    : debug_(other.getDebug()), tls_(other.getTls()), host_(other.getHost()),
      port_(other.getPort()), token_(std::move(token)),
      namespace_(other.getNamespace()), httpClient_(other.getHttpClient()),
      ownedStrategy_(other.ownedStrategy_),
      authStrategy_(ownedStrategy_.get() ? *ownedStrategy_.get()
                                         : other.getAuthenticationStrategy()),
      caBundle_(other.getCaBundle()) {}

Vault::Url Vault::Client::getUrl(const std::string &base,
                                 const Vault::Path &path) const {
  return Vault::Url{(tls_ ? "https://" : "http://") + host_ + ":" + port_ +
                    helpers::encode_path(base + path)};
}
