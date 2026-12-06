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
    lastMethod_ = "GET";
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }
  [[nodiscard]] std::optional<Vault::HttpResponse>
  post(const Vault::Url &url, const Vault::Token &token,
       [[maybe_unused]] const Vault::Namespace &ns,
       [[maybe_unused]] const std::string &value) const override {
    lastMethod_ = "POST";
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }
  [[nodiscard]] std::optional<Vault::HttpResponse>
  del(const Vault::Url &url, const Vault::Token &token,
      [[maybe_unused]] const Vault::Namespace &ns) const override {
    lastMethod_ = "DEL";
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }
  [[nodiscard]] std::optional<Vault::HttpResponse>
  list(const Vault::Url &url, const Vault::Token &token,
       [[maybe_unused]] const Vault::Namespace &ns) const override {
    lastMethod_ = "LIST";
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }

  [[nodiscard]] std::optional<Vault::HttpResponse>
  put(const Vault::Url &url, const Vault::Token &token,
      [[maybe_unused]] const Vault::Namespace &ns,
      [[maybe_unused]] const std::string &value) const override {
    lastMethod_ = "PUT";
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }

  [[nodiscard]] const std::string &lastUrl() const { return lastUrl_; }
  [[nodiscard]] const std::string &lastMethod() const { return lastMethod_; }
  [[nodiscard]] const std::vector<std::string> &tokens() const {
    return tokens_;
  }

private:
  std::optional<Vault::HttpResponse> response_;
  mutable std::string lastUrl_;
  mutable std::string lastMethod_;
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
  auto built = Vault::ConfigBuilder().build();

  REQUIRE(built.getHost().value() == "localhost");
  REQUIRE(built.getPort().value() == "8200");
  REQUIRE(built.getTls() == true);
  REQUIRE(built.getDebug() == false);
  REQUIRE(built.getConnectTimeout().value() == 10);
  REQUIRE(built.getRequestTimeout().value() == 10);
  REQUIRE(built.getLowSpeedTimeout().value() == 10);
  REQUIRE(built.getLowSpeedLimit().value() == 60);
  REQUIRE(built.getNamespace().value().empty());
  REQUIRE(built.getCaBundle() == std::filesystem::path{});
  REQUIRE(built.getTlsKeyExchangeGroups().empty());
}

TEST_CASE("VaultConfig#make options set") {
  auto built =
      Vault::ConfigBuilder()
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
          .withTlsKeyExchangeGroups(Vault::TlsKeyExchangeGroups::POST_QUANTUM)
          .build();

  REQUIRE(built.getHost().value() == "example.com");
  REQUIRE(built.getPort().value() == "8100");
  REQUIRE(built.getTls() == false);
  REQUIRE(built.getDebug() == true);
  REQUIRE(built.getVerify() == false);
  REQUIRE(built.getConnectTimeout().value() == 5);
  REQUIRE(built.getRequestTimeout().value() == 5);
  REQUIRE(built.getLowSpeedTimeout().value() == 5);
  REQUIRE(built.getLowSpeedLimit().value() == 5);
  REQUIRE(built.getNamespace().value() == "namespace");
  REQUIRE(built.getCaBundle() == std::filesystem::path{"cacert"});
  REQUIRE(built.getTlsKeyExchangeGroups() == "X25519MLKEM768");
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

TEST_CASE("Transit#sign and verify without a hash algorithm") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  auto transit = Vault::Transit(vaultClient);
  httpClient.SetResponse(okResponse("{}"));

  REQUIRE(transit.sign(Vault::Path{"pq"}, {{"input", "aGk="}}).has_value());
  REQUIRE(httpClient.lastUrl() ==
          vaultClient.getUrl("/v1/transit/", Vault::Path{"sign/pq"}).value());

  REQUIRE(transit.verify(Vault::Path{"pq"}, {{"input", "aGk="}}).has_value());
  REQUIRE(httpClient.lastUrl() ==
          vaultClient.getUrl("/v1/transit/", Vault::Path{"verify/pq"}).value());

  // The existing overloads still put the algorithm in the path.
  transit.sign(Vault::Path{"pq"}, Vault::Algorithms::SHA2_256, {});
  REQUIRE(httpClient.lastUrl() ==
          vaultClient.getUrl("/v1/transit/", Vault::Path{"sign/pq/sha2-256"})
              .value());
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

TEST_CASE("VaultClient#getUrl percent-encodes the path") {
  auto strategy = SuccessfulAuth();
  auto vaultClient = Vault::Client(config, strategy);
  const auto prefix = std::string{"https://localhost:8200/v1/secret/data/"};

  auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/secret/data/", Vault::Path{path}).value();
  };

  // Characters that would otherwise end the path or change its meaning.
  REQUIRE(url("a?b") == prefix + "a%3Fb");
  REQUIRE(url("a#b") == prefix + "a%23b");
  REQUIRE(url("a b") == prefix + "a%20b");
  REQUIRE(url("100%") == prefix + "100%25");
  REQUIRE(url("caf\xC3\xA9") == prefix + "caf%C3%A9");
  REQUIRE(url("\"<>\\^`{|}") == prefix + "%22%3C%3E%5C%5E%60%7B%7C%7D");

  // Characters allowed in a path are kept, including '/' between segments.
  REQUIRE(url("app/config/db") == prefix + "app/config/db");
  REQUIRE(url("Az09-._~!$&'()*+,;=:@") == prefix + "Az09-._~!$&'()*+,;=:@");

  // Dot segments are left for Vault to reject (see HttpClient).
  REQUIRE(url("../../sys/health") == prefix + "../../sys/health");
}

TEST_CASE("KeyValue#read with a version keeps the query unencoded") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));

  auto kv = Vault::KeyValue(vaultClient);
  REQUIRE(kv.read(Vault::Path{"a?b"}, Vault::SecretVersion{2}).has_value());
  REQUIRE(httpClient.lastUrl() ==
          "https://localhost:8200/v1/secret/data/a%3Fb?version=2");
}

TEST_CASE("Unused-parameter fixes: new overloads hit the documented URLs") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };

  REQUIRE(Vault::Identity::Entity(vaultClient).listByName());
  REQUIRE(httpClient.lastUrl() == url("identity/entity/name"));
  REQUIRE(Vault::Identity::Group(vaultClient).listByName());
  REQUIRE(httpClient.lastUrl() == url("identity/group/name"));
  REQUIRE(Vault::Identity::IdentityTokens(vaultClient)
              .introspectSignedIdToken({{"token", "t"}}));
  REQUIRE(httpClient.lastUrl() == url("identity/oidc/introspect"));

  auto cors = Vault::Sys::Cors(vaultClient);
  REQUIRE(cors.configure({{"allowed_origins", "*"}}));
  REQUIRE(httpClient.lastUrl() == url("sys/config/cors"));
  REQUIRE(cors.read());
  REQUIRE(httpClient.lastUrl() == url("sys/config/cors"));
  REQUIRE(cors.del());
  REQUIRE(httpClient.lastUrl() == url("sys/config/cors"));

  REQUIRE(Vault::Sys::Mfa::Duo(vaultClient).del(Vault::Path{"m"}));
  REQUIRE(httpClient.lastUrl() == url("sys/mfa/method/duo/m"));
  REQUIRE(Vault::Sys::Mfa::Okta(vaultClient).del(Vault::Path{"m"}));
  REQUIRE(httpClient.lastUrl() == url("sys/mfa/method/okta/m"));
  REQUIRE(Vault::Sys::Mfa::PingId(vaultClient).del(Vault::Path{"m"}));
  REQUIRE(httpClient.lastUrl() == url("sys/mfa/method/pingid/m"));
  REQUIRE(Vault::Sys::Mfa::Totp(vaultClient).del(Vault::Path{"m"}));
  REQUIRE(httpClient.lastUrl() == url("sys/mfa/method/totp/m"));
}

#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
TEST_CASE("Unused-parameter fixes: deprecated overloads still work") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const auto ignored = Vault::Path{"ignored"};

  REQUIRE(Vault::Identity::Entity(vaultClient).listByName(ignored));
  REQUIRE(httpClient.lastUrl() == url("identity/entity/name"));
  REQUIRE(Vault::Identity::Group(vaultClient).listByName(ignored));
  REQUIRE(httpClient.lastUrl() == url("identity/group/name"));
  REQUIRE(Vault::Identity::IdentityTokens(vaultClient)
              .introspectSignedIdToken(ignored, {{"token", "t"}}));
  REQUIRE(httpClient.lastUrl() == url("identity/oidc/introspect"));

  auto cors = Vault::Sys::Cors(vaultClient);
  REQUIRE(cors.configure(ignored, {{"allowed_origins", "*"}}));
  REQUIRE(httpClient.lastUrl() == url("sys/config/cors"));
  REQUIRE(cors.read(ignored));
  REQUIRE(httpClient.lastUrl() == url("sys/config/cors"));
  REQUIRE(cors.del(ignored));
  REQUIRE(httpClient.lastUrl() == url("sys/config/cors"));

  REQUIRE(Vault::Sys::Mfa::Duo(vaultClient).del(Vault::Path{"m"}, {}));
  REQUIRE(httpClient.lastUrl() == url("sys/mfa/method/duo/m"));
}
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

// A copyable strategy that counts how often it authenticates, so tests can
// tell which copy of a strategy a Client uses.
class CountingStrategy : public Vault::AuthenticationStrategy {
public:
  std::optional<Vault::AuthenticationResponse>
  authenticate([[maybe_unused]] const Vault::Client &client) override {
    ++calls;
    return Vault::AuthenticationResponse{
        Vault::HttpResponseBodyString{""},
        Vault::Token{"token-" + std::to_string(calls)}};
  }

  int calls = 0;
};

static int callsOf(const Vault::Client &client) {
  return dynamic_cast<CountingStrategy &>(client.getAuthenticationStrategy())
      .calls;
}

// Builds a client from a temporary strategy, which goes away when this
// function returns: the pattern that left a dangling reference before.
static Vault::Client makeOwningClient() {
  return Vault::Client{config, CountingStrategy{}};
}

TEST_CASE("Client#keeps its own copy of a temporary strategy") {
  auto client = makeOwningClient();

  REQUIRE(client.getToken().value() == "token-1");
  REQUIRE(callsOf(client) == 1);

  // The strategy is still alive and usable to authenticate again.
  auto again = client.getAuthenticationStrategy().authenticate(client);
  REQUIRE(again);
  REQUIRE(again->token.value() == "token-2");
  REQUIRE(callsOf(client) == 2);
}

TEST_CASE("Client#takes a moved-from named strategy as its own") {
  CountingStrategy strategy;
  auto client = Vault::Client{config, std::move(strategy)};

  REQUIRE(&client.getAuthenticationStrategy() != &strategy);
  REQUIRE(callsOf(client) == 1);
}

TEST_CASE("Client#copies own independent copies of an owned strategy") {
  auto original = makeOwningClient();
  auto copy = original;
  auto withToken = Vault::Client{original, Vault::Token{"other"}};

  REQUIRE(&copy.getAuthenticationStrategy() !=
          &original.getAuthenticationStrategy());
  REQUIRE(&withToken.getAuthenticationStrategy() !=
          &original.getAuthenticationStrategy());
  REQUIRE(copy.getToken().value() == "token-1");
  REQUIRE(withToken.getToken().value() == "other");

  copy.getAuthenticationStrategy().authenticate(copy);
  REQUIRE(callsOf(copy) == 2);
  REQUIRE(callsOf(original) == 1);
  REQUIRE(callsOf(withToken) == 1);
}

TEST_CASE("Client#copies outlive the client they were copied from") {
  std::optional<Vault::Client> copy;
  {
    auto original = makeOwningClient();
    copy.emplace(original, Vault::Token{"other"});
  }

  auto again = copy->getAuthenticationStrategy().authenticate(*copy);
  REQUIRE(again);
  REQUIRE(again->token.value() == "token-2");
}

TEST_CASE("Client#refers to a named strategy, as before") {
  CountingStrategy strategy;
  auto client = Vault::Client{config, strategy};
  auto copy = client;
  auto withToken = Vault::Client{client, Vault::Token{"other"}};

  REQUIRE(&client.getAuthenticationStrategy() == &strategy);
  REQUIRE(&copy.getAuthenticationStrategy() == &strategy);
  REQUIRE(&withToken.getAuthenticationStrategy() == &strategy);
  REQUIRE(strategy.calls == 1);
}

TEST_CASE("Client#owning constructors also take error callbacks") {
  int httpErrors = 0;
  auto client = Vault::Client{
      config, CountingStrategy{},
      [&]([[maybe_unused]] const std::string &error) { ++httpErrors; }};

  REQUIRE(client.getToken().value() == "token-1");
  REQUIRE(callsOf(client) == 1);
}

// The library's own strategies are constructed here, outside the library.
// On Windows with libvault as a DLL, that used to leave them with a broken
// vtable pointer, so the first virtual call crashed.
TEST_CASE("Client#works with the library's own strategies") {
  Vault::TokenStrategy borrowed{Vault::Token{"borrowed"}};
  auto borrowing = Vault::Client{config, borrowed};
  REQUIRE(borrowing.getToken().value() == "borrowed");

  auto owning =
      Vault::Client{config, Vault::TokenStrategy{Vault::Token{"owned"}}};
  REQUIRE(owning.getToken().value() == "owned");
  auto again = owning.getAuthenticationStrategy().authenticate(owning);
  REQUIRE(again);
  REQUIRE(again->token.value() == "owned");

  auto copy = owning;
  REQUIRE(copy.getAuthenticationStrategy().authenticate(copy)->token.value() ==
          "owned");
}

TEST_CASE("IdentityTokens#listNamedKeys sends a LIST, not a DELETE") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));

  REQUIRE(Vault::Identity::IdentityTokens(vaultClient).listNamedKeys());
  REQUIRE(httpClient.lastMethod() == "LIST");
  REQUIRE(httpClient.lastUrl() ==
          vaultClient.getUrl("/v1/", Vault::Path{"identity/oidc/key"}).value());
}
