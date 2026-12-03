#include <catch2/catch_test_macros.hpp>
#include <optional>
#include <sstream>
#include <utility>
#include <vector>

#include "VaultClient.h"

class FailedAuth : public Vault::AuthenticationStrategy {
public:
  std::optional<Vault::AuthenticationResponse>
  authenticate([[maybe_unused]] const Vault::Client &client) override {
    return std::nullopt;
  }
};

class SuccessfulAuth : public Vault::AuthenticationStrategy {
public:
  std::optional<Vault::AuthenticationResponse>
  authenticate([[maybe_unused]] const Vault::Client &client) override {
    return std::optional<Vault::AuthenticationResponse>(
        {Vault::HttpResponseBodyString{""}, Vault::Token{"success"}});
  }
};

class MockHttpClient : public Vault::HttpClient {
public:
  explicit MockHttpClient(Vault::Config &config) : HttpClient(config) {}

  void SetResponse(std::optional<Vault::HttpResponse> response) {
    response_ = std::move(response);
  }

  [[nodiscard]] std::optional<Vault::HttpResponse>
  get(const Vault::Url &url, const Vault::Token &token,
      [[maybe_unused]] const Vault::Namespace &ns) const override {
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }
  [[nodiscard]] std::optional<Vault::HttpResponse>
  post(const Vault::Url &url, const Vault::Token &token,
       [[maybe_unused]] const Vault::Namespace &ns,
       [[maybe_unused]] const std::string &value) const override {
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }
  [[nodiscard]] std::optional<Vault::HttpResponse>
  del(const Vault::Url &url, const Vault::Token &token,
      [[maybe_unused]] const Vault::Namespace &ns) const override {
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }
  [[nodiscard]] std::optional<Vault::HttpResponse>
  list(const Vault::Url &url, const Vault::Token &token,
       [[maybe_unused]] const Vault::Namespace &ns) const override {
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }

  [[nodiscard]] const std::string &lastUrl() const { return lastUrl_; }
  [[nodiscard]] const std::vector<std::string> &tokens() const {
    return tokens_;
  }

private:
  std::optional<Vault::HttpResponse> response_;
  mutable std::string lastUrl_;
  mutable std::vector<std::string> tokens_;
};

static Vault::HttpResponse okResponse(const std::string &body) {
  return Vault::HttpResponse{Vault::HttpResponseStatusCode{200},
                             Vault::HttpResponseUrl{"http://example.com"},
                             Vault::HttpResponseBodyString{body}};
}

class MockVaultClient : public Vault::Client {
public:
  MockVaultClient(Vault::Config &config,                       // NOLINT
                  Vault::AuthenticationStrategy &authStrategy, // NOLINT
                  const MockHttpClient &mockHttpClient)
      : Vault::Client(config, authStrategy), mockHttpClient_(mockHttpClient) {}

  [[nodiscard]] const Vault::HttpClient &getHttpClient() const override {
    return mockHttpClient_;
  }

private:
  const MockHttpClient &mockHttpClient_;
};

auto config = Vault::ConfigBuilder().build();

TEST_CASE("VaultClient#is_authenticated failure") {
  auto strategy = FailedAuth();
  auto vaultClient = Vault::Client(config, strategy);
  REQUIRE(!vaultClient.is_authenticated());
}

TEST_CASE("VaultClient#is_authenticated success") {
  auto strategy = SuccessfulAuth();
  auto vaultClient = Vault::Client(config, strategy);
  REQUIRE(vaultClient.is_authenticated());
}

TEST_CASE("VaultClient#getUrl") {
  auto strategy = SuccessfulAuth();
  auto vaultClient = Vault::Client(config, strategy);
  REQUIRE(vaultClient.getUrl("/base", Vault::Path{"/path"}).value() ==
          "https://localhost:8200/base/path");
}

TEST_CASE("VaultClient#getUrl tls false") {
  auto strategy = SuccessfulAuth();
  auto vaultClient = Vault::Client(
      Vault::ConfigBuilder().withTlsEnabled(false).build(), strategy);
  REQUIRE(vaultClient.getUrl("/base", Vault::Path{"/path"}).value() ==
          "http://localhost:8200/base/path");
}

TEST_CASE("VaultClient#getToken") {
  auto strategy = SuccessfulAuth();
  auto vaultClient = Vault::Client(config, strategy);
  REQUIRE(vaultClient.getToken().value() == "success");
}

TEST_CASE("VaultClient#getNamespace") {
  auto strategy = SuccessfulAuth();
  auto vaultClient = Vault::Client(
      Vault::ConfigBuilder().withNamespace(Vault::Namespace{"ns"}).build(),
      strategy);
  REQUIRE(vaultClient.getNamespace().value() == "ns");
}

TEST_CASE("HttpClient#is_success when response is empty") {
  auto response = std::nullopt;
  REQUIRE(!Vault::HttpClient::is_success(response));
}

TEST_CASE("HttpClient#is_success when status code not 200") {
  auto response = std::optional<Vault::HttpResponse>(
      {Vault::HttpResponseStatusCode{403},
       Vault::HttpResponseUrl{"http://example.com"},
       Vault::HttpResponseBodyString{"Permission Denied"}});
  REQUIRE(!Vault::HttpClient::is_success(response));
}

TEST_CASE("HttpClient#is_success when status 200") {
  auto response = std::optional<Vault::HttpResponse>(
      {Vault::HttpResponseStatusCode{200},
       Vault::HttpResponseUrl{"http://example.com"},
       Vault::HttpResponseBodyString{"OK"}});
  REQUIRE(Vault::HttpClient::is_success(response));
}

TEST_CASE("Tiny#base operators check") {
  {
    const auto token1 = Vault::Token{"hello"};
    const auto token2 = Vault::Token{"token"};

    REQUIRE(token1 + token2 == "hellotoken");
    REQUIRE(token2 + token1 == "tokenhello");
  }
  {
    const auto host = Vault::Host{"example.com"};
    const auto port = Vault::Port{":6000"};
    const auto url = std::string{"http://"} + host + port;

    REQUIRE(url == "http://example.com:6000");
  }
  {
    std::stringstream outStream;
    outStream << "http://" << Vault::Host{"example.com"} << ":"
              << std::to_string(6000ul);

    REQUIRE(outStream.str() == "http://example.com:6000");
  }
  {
    REQUIRE(
        Vault::Url{Vault::Host{"example.com"} + Vault::Port{":6000"}}.value() ==
        "example.com:6000");
    REQUIRE(Vault::Url{"example.com" + Vault::Port{":6000"}}.value() ==
            "example.com:6000");
    REQUIRE(Vault::Url{Vault::Host{"example.com"} + ":6000"}.value() ==
            "example.com:6000");
  }
}

TEST_CASE("VaultConfig#make default") {
  config = Vault::ConfigBuilder().build();

  REQUIRE(config.getHost().value() == "localhost");
  REQUIRE(config.getPort().value() == "8200");
  REQUIRE(config.getTls() == true);
  REQUIRE(config.getDebug() == false);
  REQUIRE(config.getConnectTimeout().value() == 10);
  REQUIRE(config.getRequestTimeout().value() == 10);
  REQUIRE(config.getLowSpeedTimeout().value() == 10);
  REQUIRE(config.getLowSpeedLimit().value() == 60);
  REQUIRE(config.getNamespace().value().empty());
  REQUIRE(config.getCaBundle() == std::filesystem::path{});
}

TEST_CASE("VaultConfig#make options set") {
  config = Vault::ConfigBuilder()
               .withHost(Vault::Host{"example.com"})
               .withPort(Vault::Port{"8100"})
               .withTlsVerification(false)
               .withTlsEnabled(false)
               .withDebug(true)
               .withConnectTimeout(Vault::Timeout{5})
               .withRequestTimeout(Vault::Timeout{5})
               .withLowSpeedTimeout(Vault::Timeout{5})
               .withLowSpeedLimit(Vault::Threshold{5})
               .withNamespace(Vault::Namespace{"namespace"})
               .withCaBundle(std::filesystem::path{"cacert"})
               .build();

  REQUIRE(config.getHost().value() == "example.com");
  REQUIRE(config.getPort().value() == "8100");
  REQUIRE(config.getTls() == false);
  REQUIRE(config.getDebug() == true);
  REQUIRE(config.getVerify() == false);
  REQUIRE(config.getConnectTimeout().value() == 5);
  REQUIRE(config.getRequestTimeout().value() == 5);
  REQUIRE(config.getLowSpeedTimeout().value() == 5);
  REQUIRE(config.getLowSpeedLimit().value() == 5);
  REQUIRE(config.getNamespace().value() == "namespace");
  REQUIRE(config.getCaBundle() == std::filesystem::path{"cacert"});
}

TEST_CASE("MockHttpClient#return mocked response") {
  auto httpClient = MockHttpClient(config);

  httpClient.SetResponse(std::nullopt);
  REQUIRE(httpClient.get(Vault::Url("/test"), Vault::Token("foo"),
                         Vault::Namespace("bar")) == std::nullopt);
  REQUIRE(httpClient.post(Vault::Url("/test"), Vault::Token("foo"),
                          Vault::Namespace("bar"), "baz") == std::nullopt);
  REQUIRE(httpClient.del(Vault::Url("/test"), Vault::Token("foo"),
                         Vault::Namespace("bar")) == std::nullopt);
  REQUIRE(httpClient.list(Vault::Url("/test"), Vault::Token("foo"),
                          Vault::Namespace("bar")) == std::nullopt);

  auto resp =
      Vault::HttpResponse{Vault::HttpResponseStatusCode{200},
                          Vault::HttpResponseUrl{"http://example.com/test"},
                          Vault::HttpResponseBodyString("success")};
  httpClient.SetResponse(resp);
  auto getResp = httpClient.get(Vault::Url("/test"), Vault::Token("foo"),
                                Vault::Namespace("bar"));
  REQUIRE(getResp.has_value());
  REQUIRE(getResp->statusCode.value() == resp.statusCode.value());
  REQUIRE(getResp->body.value() == resp.body.value());
  auto postResp = httpClient.post(Vault::Url("/test"), Vault::Token("foo"),
                                  Vault::Namespace("bar"), "baz");
  REQUIRE(postResp.has_value());
  REQUIRE(postResp->statusCode.value() == resp.statusCode.value());
  REQUIRE(postResp->body.value() == resp.body.value());
  auto delResp = httpClient.del(Vault::Url("/test"), Vault::Token("foo"),
                                Vault::Namespace("bar"));
  REQUIRE(delResp.has_value());
  REQUIRE(delResp->statusCode.value() == resp.statusCode.value());
  REQUIRE(delResp->body.value() == resp.body.value());
  auto listResp = httpClient.list(Vault::Url("/test"), Vault::Token("foo"),
                                  Vault::Namespace("bar"));
  REQUIRE(listResp.has_value());
  REQUIRE(listResp->statusCode.value() == resp.statusCode.value());
  REQUIRE(listResp->body.value() == resp.body.value());
}

TEST_CASE("MockVaultClient#mock getHttpClient") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);

  REQUIRE(&(vaultClient.getHttpClient()) == &httpClient);
}

TEST_CASE("Tiny#explicit conversion to const reference") {
  const auto path = Vault::Path{"secret"};
  const auto &value = static_cast<const std::string &>(path);

  REQUIRE(value == "secret");
  REQUIRE(&value == &path.value());
}

TEST_CASE("Ldap#is usable from client code") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));

  auto ldap = Vault::Ldap(vaultClient);
  auto response = ldap.readConfig();

  REQUIRE(response.has_value());
  REQUIRE(httpClient.lastUrl() ==
          vaultClient.getUrl("/v1/auth/ldap/", Vault::Path{"config"}).value());
}

TEST_CASE("Sys::Mfa#method classes are usable from client code") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));

  REQUIRE(Vault::Sys::Mfa::Duo(vaultClient).read(Vault::Path{"m"}).has_value());
  REQUIRE(
      httpClient.lastUrl() ==
      vaultClient.getUrl("/v1/sys/mfa/method/duo/", Vault::Path{"m"}).value());
  REQUIRE(
      Vault::Sys::Mfa::Okta(vaultClient).read(Vault::Path{"m"}).has_value());
  REQUIRE(
      httpClient.lastUrl() ==
      vaultClient.getUrl("/v1/sys/mfa/method/okta/", Vault::Path{"m"}).value());
  REQUIRE(
      Vault::Sys::Mfa::PingId(vaultClient).read(Vault::Path{"m"}).has_value());
  REQUIRE(httpClient.lastUrl() ==
          vaultClient.getUrl("/v1/sys/mfa/method/pingid/", Vault::Path{"m"})
              .value());
  REQUIRE(
      Vault::Sys::Mfa::Totp(vaultClient).read(Vault::Path{"m"}).has_value());
  REQUIRE(
      httpClient.lastUrl() ==
      vaultClient.getUrl("/v1/sys/mfa/method/totp/", Vault::Path{"m"}).value());
}

TEST_CASE("HttpConsumer#authenticate extracts the client token") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  const auto url = Vault::Url{"https://localhost:8200/v1/auth/x/login"};
  const auto body = []() { return std::string{"{}"}; };

  httpClient.SetResponse(okResponse(R"({"auth":{"client_token":"t0k3n"}})"));
  auto response = Vault::HttpConsumer::authenticate(vaultClient, url, body);
  REQUIRE(response.has_value());
  REQUIRE(response->token.value() == "t0k3n");
}

TEST_CASE("HttpConsumer#authenticate does not throw on an unexpected body") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  const auto url = Vault::Url{"https://localhost:8200/v1/auth/x/login"};
  const auto body = []() { return std::string{"{}"}; };

  for (const auto *payload : {"not json", "{}", R"({"auth":null})",
                              R"({"auth":{"client_token":42}})"}) {
    httpClient.SetResponse(okResponse(payload));
    std::optional<Vault::AuthenticationResponse> response;
    REQUIRE_NOTHROW(
        response = Vault::HttpConsumer::authenticate(vaultClient, url, body));
    REQUIRE_FALSE(response.has_value());
  }
}

TEST_CASE("Transit#decrypt decodes the plaintext") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  auto transit = Vault::Transit(vaultClient);

  httpClient.SetResponse(okResponse(R"({"data":{"plaintext":"aGVsbG8="}})"));
  auto response = transit.decrypt(Vault::Path{"mykey"}, {});
  REQUIRE(response.has_value());
  REQUIRE(response.value() == "hello");
}

TEST_CASE("Transit#decrypt does not throw on an unexpected body") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  auto transit = Vault::Transit(vaultClient);

  for (const auto *payload : {"not json", "{}", R"({"data":{}})"}) {
    httpClient.SetResponse(okResponse(payload));
    std::optional<std::string> response;
    REQUIRE_NOTHROW(response = transit.decrypt(Vault::Path{"mykey"}, {}));
    REQUIRE_FALSE(response.has_value());
  }
}

TEST_CASE("WrappedSecretAppRoleStrategy#owns its token") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);

  // Constructed from a temporary: the strategy must not keep a reference to it.
  auto wrapped = Vault::WrappedSecretAppRoleStrategy(
      Vault::RoleId{"role"}, Vault::Token{"wrapping-token"});

  // One mocked response serves both the unwrap and the AppRole login.
  httpClient.SetResponse(okResponse(
      R"({"data":{"secret_id":"s3cr3t"},"auth":{"client_token":"t0k3n"}})"));
  auto response = wrapped.authenticate(vaultClient);
  REQUIRE(response.has_value());
  REQUIRE(response->token.value() == "t0k3n");
  REQUIRE_FALSE(httpClient.tokens().empty());
  REQUIRE(httpClient.tokens().front() == "wrapping-token");
}

TEST_CASE("WrappedSecretAppRoleStrategy#does not throw on an unexpected body") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  auto wrapped = Vault::WrappedSecretAppRoleStrategy(
      Vault::RoleId{"role"}, Vault::Token{"wrapping-token"});

  for (const auto *payload :
       {"not json", "{}", R"({"data":{"secret_id":7}})"}) {
    httpClient.SetResponse(okResponse(payload));
    std::optional<Vault::AuthenticationResponse> response;
    REQUIRE_NOTHROW(response = wrapped.authenticate(vaultClient));
    REQUIRE_FALSE(response.has_value());
  }
}
