#include <catch2/catch_test_macros.hpp>
#include <functional>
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
    lastBody_.clear();
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }
  [[nodiscard]] std::optional<Vault::HttpResponse>
  post(const Vault::Url &url, const Vault::Token &token,
       [[maybe_unused]] const Vault::Namespace &ns,
       const std::string &value) const override {
    lastMethod_ = "POST";
    lastBody_ = value;
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }
  [[nodiscard]] std::optional<Vault::HttpResponse>
  del(const Vault::Url &url, const Vault::Token &token,
      [[maybe_unused]] const Vault::Namespace &ns) const override {
    lastMethod_ = "DEL";
    lastBody_.clear();
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }
  [[nodiscard]] std::optional<Vault::HttpResponse>
  list(const Vault::Url &url, const Vault::Token &token,
       [[maybe_unused]] const Vault::Namespace &ns) const override {
    lastMethod_ = "LIST";
    lastBody_.clear();
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }

  [[nodiscard]] std::optional<Vault::HttpResponse>
  put(const Vault::Url &url, const Vault::Token &token,
      [[maybe_unused]] const Vault::Namespace &ns,
      const std::string &value) const override {
    lastMethod_ = "PUT";
    lastBody_ = value;
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }

  [[nodiscard]] std::optional<Vault::HttpResponse>
  del(const Vault::Url &url, const Vault::Token &token,
      [[maybe_unused]] const Vault::Namespace &ns,
      const std::string &value) const override {
    lastMethod_ = "DEL";
    lastBody_ = value;
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }

  [[nodiscard]] std::optional<Vault::HttpResponse>
  patch(const Vault::Url &url, const Vault::Token &token,
        [[maybe_unused]] const Vault::Namespace &ns,
        const std::string &value) const override {
    lastMethod_ = "PATCH";
    lastBody_ = value;
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }

  // Streams the chunks set with SetStream, stopping when the callback does.
  [[nodiscard]] std::optional<Vault::HttpResponse>
  stream(const Vault::Url &url, const Vault::Token &token,
         [[maybe_unused]] const Vault::Namespace &ns,
         const Vault::StreamCallback &callback) const override {
    lastMethod_ = "GET";
    lastBody_.clear();
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    for (const auto &chunk : stream_) {
      if (!callback(chunk)) {
        break;
      }
    }
    return response_;
  }

  void SetStream(std::vector<std::string> chunks) {
    stream_ = std::move(chunks);
  }

  [[nodiscard]] const std::string &lastUrl() const { return lastUrl_; }
  [[nodiscard]] const std::string &lastBody() const { return lastBody_; }
  [[nodiscard]] const std::string &lastMethod() const { return lastMethod_; }
  [[nodiscard]] const std::vector<std::string> &tokens() const {
    return tokens_;
  }

private:
  std::optional<Vault::HttpResponse> response_;
  mutable std::string lastUrl_;
  mutable std::string lastMethod_;
  mutable std::string lastBody_;
  std::vector<std::string> stream_;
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

TEST_CASE("Sys#endpoints added for the missing /sys API use the documented "
          "methods and URLs") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Parameters none{};
  const Vault::Path name{"n"};
  const Vault::Path type{"t"};

  Vault::Sys sys(vaultClient);
  Vault::Sys::Counters counters(vaultClient);
  Vault::Sys::Rekey rekey(vaultClient);
  Vault::Sys::RekeyRecoveryKey recovery(vaultClient);
  Vault::Sys::Raft raft(vaultClient);
  Vault::Sys::Replication replication(vaultClient);
  Vault::Sys::Replication::Dr dr(vaultClient);
  Vault::Sys::Replication::Performance performance(vaultClient);
  Vault::Sys::Quotas quotas(vaultClient);
  Vault::Sys::Loggers loggers(vaultClient);
  Vault::Sys::LockedUsers lockedUsers(vaultClient);
  Vault::Sys::Policies::Password password(vaultClient);
  Vault::Sys::PluginRuntimes runtimes(vaultClient);
  Vault::Sys::ManagedKeys managedKeys(vaultClient);
  Vault::Sys::Sync sync(vaultClient);

  struct Call {
    std::function<std::optional<std::string>()> call;
    std::string method;
    std::string path;
  };
  const std::vector<Call> calls = {
      {[&] { return sys.haStatus(); }, "GET", "sys/ha-status"},
      {[&] { return sys.versionHistory(); }, "LIST", "sys/version-history"},
      {[&] { return sys.sealBackendStatus(); }, "GET",
       "sys/seal-backend-status"},
      {[&] { return sys.inFlightRequests(); }, "GET", "sys/in-flight-req"},
      {[&] { return sys.experiments(); }, "GET", "sys/experiments"},
      {[&] { return sys.resultantAcl(); }, "GET",
       "sys/internal/ui/resultant-acl"},
      {[&] { return sys.reload(Vault::Path{"license"}); }, "POST",
       "sys/config/reload/license"},

      {[&] { return counters.activity(); }, "GET",
       "sys/internal/counters/activity"},
      {[&] { return counters.activityMonthly(); }, "GET",
       "sys/internal/counters/activity/monthly"},
      {[&] { return counters.activityCumulative(none); }, "GET",
       "sys/internal/counters/activity/cumulative"},
      {[&] { return counters.exportActivity(none); }, "GET",
       "sys/internal/counters/activity/export"},
      {[&] { return counters.readConfiguration(); }, "GET",
       "sys/internal/counters/config"},
      {[&] { return counters.configure(none); }, "POST",
       "sys/internal/counters/config"},

      {[&] { return rekey.read(); }, "GET", "sys/rekey/init"},
      {[&] { return rekey.start(none); }, "PUT", "sys/rekey/init"},
      {[&] { return rekey.cancel(none); }, "DEL", "sys/rekey/init"},
      {[&] { return rekey.update(none); }, "PUT", "sys/rekey/update"},
      {[&] { return rekey.readBackup(); }, "GET", "sys/rekey/backup"},
      {[&] { return rekey.deleteBackup(); }, "DEL", "sys/rekey/backup"},
      {[&] { return rekey.readVerification(); }, "GET", "sys/rekey/verify"},
      {[&] { return rekey.verify(none); }, "PUT", "sys/rekey/verify"},
      {[&] { return rekey.cancelVerification(); }, "DEL", "sys/rekey/verify"},

      {[&] { return recovery.read(); }, "GET", "sys/rekey-recovery-key/init"},
      {[&] { return recovery.start(none); }, "PUT",
       "sys/rekey-recovery-key/init"},
      {[&] { return recovery.cancel(none); }, "DEL",
       "sys/rekey-recovery-key/init"},
      {[&] { return recovery.update(none); }, "PUT",
       "sys/rekey-recovery-key/update"},
      {[&] { return recovery.readBackup(); }, "GET",
       "sys/rekey/recovery-key-backup"},
      {[&] { return recovery.deleteBackup(); }, "DEL",
       "sys/rekey/recovery-key-backup"},
      {[&] { return recovery.readVerification(); }, "GET",
       "sys/rekey-recovery-key/verify"},
      {[&] { return recovery.verify(none); }, "PUT",
       "sys/rekey-recovery-key/verify"},
      {[&] { return recovery.cancelVerification(); }, "DEL",
       "sys/rekey-recovery-key/verify"},

      {[&] { return raft.join(none); }, "POST", "sys/storage/raft/join"},
      {[&] { return raft.configuration(); }, "GET",
       "sys/storage/raft/configuration"},
      {[&] { return raft.removePeer(none); }, "POST",
       "sys/storage/raft/remove-peer"},
      {[&] { return raft.bootstrap(); }, "POST", "sys/storage/raft/bootstrap"},
      {[&] { return raft.snapshot(); }, "GET", "sys/storage/raft/snapshot"},
      {[&] { return raft.restoreSnapshot("s"); }, "POST",
       "sys/storage/raft/snapshot"},
      {[&] { return raft.forceRestoreSnapshot("s"); }, "POST",
       "sys/storage/raft/snapshot-force"},
      {[&] { return raft.autopilotState(); }, "GET",
       "sys/storage/raft/autopilot/state"},
      {[&] { return raft.readAutopilotConfiguration(); }, "GET",
       "sys/storage/raft/autopilot/configuration"},
      {[&] { return raft.configureAutopilot(none); }, "POST",
       "sys/storage/raft/autopilot/configuration"},
      {[&] { return raft.listAutoSnapshotConfigurations(); }, "LIST",
       "sys/storage/raft/snapshot-auto/config"},
      {[&] { return raft.readAutoSnapshotConfiguration(name); }, "GET",
       "sys/storage/raft/snapshot-auto/config/n"},
      {[&] { return raft.configureAutoSnapshot(name, none); }, "POST",
       "sys/storage/raft/snapshot-auto/config/n"},
      {[&] { return raft.deleteAutoSnapshotConfiguration(name); }, "DEL",
       "sys/storage/raft/snapshot-auto/config/n"},
      {[&] { return raft.autoSnapshotStatus(name); }, "GET",
       "sys/storage/raft/snapshot-auto/status/n"},
      {[&] { return raft.loadAutoSnapshot(name, none); }, "POST",
       "sys/storage/raft/snapshot-auto/snapshot-load/n"},

      {[&] { return replication.status(); }, "GET", "sys/replication/status"},
      {[&] { return replication.recover(); }, "POST",
       "sys/replication/recover"},
      {[&] { return replication.reindex(none); }, "POST",
       "sys/replication/reindex"},
      {[&] { return replication.merkleCheck(); }, "POST",
       "sys/replication/merkle-check"},

      {[&] { return dr.status(); }, "GET", "sys/replication/dr/status"},
      {[&] { return dr.enablePrimary(none); }, "POST",
       "sys/replication/dr/primary/enable"},
      {[&] { return dr.demotePrimary(); }, "POST",
       "sys/replication/dr/primary/demote"},
      {[&] { return dr.disablePrimary(); }, "POST",
       "sys/replication/dr/primary/disable"},
      {[&] { return dr.generateSecondaryToken(none); }, "POST",
       "sys/replication/dr/primary/secondary-token"},
      {[&] { return dr.revokeSecondary(none); }, "POST",
       "sys/replication/dr/primary/revoke-secondary"},
      {[&] { return dr.generatePublicKey(); }, "POST",
       "sys/replication/dr/secondary/generate-public-key"},
      {[&] { return dr.enableSecondary(none); }, "POST",
       "sys/replication/dr/secondary/enable"},
      {[&] { return dr.promoteSecondary(none); }, "POST",
       "sys/replication/dr/secondary/promote"},
      {[&] { return dr.disableSecondary(none); }, "POST",
       "sys/replication/dr/secondary/disable"},
      {[&] { return dr.updatePrimary(none); }, "POST",
       "sys/replication/dr/secondary/update-primary"},
      {[&] { return dr.readOperationTokenAttempt(); }, "GET",
       "sys/replication/dr/secondary/generate-operation-token/attempt"},
      {[&] { return dr.startOperationTokenAttempt(none); }, "PUT",
       "sys/replication/dr/secondary/generate-operation-token/attempt"},
      {[&] { return dr.cancelOperationTokenAttempt(); }, "DEL",
       "sys/replication/dr/secondary/generate-operation-token/attempt"},
      {[&] { return dr.updateOperationToken(none); }, "PUT",
       "sys/replication/dr/secondary/generate-operation-token/update"},
      {[&] { return dr.deleteOperationToken(none); }, "POST",
       "sys/replication/dr/secondary/operation-token/delete"},
      {[&] { return dr.reindexSecondary(none); }, "POST",
       "sys/replication/dr/secondary/reindex"},
      {[&] { return dr.merkleCheckSecondary(none); }, "POST",
       "sys/replication/dr/secondary/merkle-check"},

      {[&] { return performance.status(); }, "GET",
       "sys/replication/performance/status"},
      {[&] { return performance.enablePrimary(none); }, "POST",
       "sys/replication/performance/primary/enable"},
      {[&] { return performance.demotePrimary(); }, "POST",
       "sys/replication/performance/primary/demote"},
      {[&] { return performance.disablePrimary(); }, "POST",
       "sys/replication/performance/primary/disable"},
      {[&] { return performance.generateSecondaryToken(none); }, "POST",
       "sys/replication/performance/primary/secondary-token"},
      {[&] { return performance.revokeSecondary(none); }, "POST",
       "sys/replication/performance/primary/revoke-secondary"},
      {[&] { return performance.createPathsFilter(name, none); }, "POST",
       "sys/replication/performance/primary/paths-filter/n"},
      {[&] { return performance.readPathsFilter(name); }, "GET",
       "sys/replication/performance/primary/paths-filter/n"},
      {[&] { return performance.deletePathsFilter(name); }, "DEL",
       "sys/replication/performance/primary/paths-filter/n"},
      {[&] { return performance.readPrimaryDynamicFilter(name); }, "GET",
       "sys/replication/performance/primary/dynamic-filter/n"},
      {[&] { return performance.readSecondaryDynamicFilter(name); }, "GET",
       "sys/replication/performance/secondary/dynamic-filter/n"},
      {[&] { return performance.generatePublicKey(); }, "POST",
       "sys/replication/performance/secondary/generate-public-key"},
      {[&] { return performance.enableSecondary(none); }, "POST",
       "sys/replication/performance/secondary/enable"},
      {[&] { return performance.promoteSecondary(none); }, "POST",
       "sys/replication/performance/secondary/promote"},
      {[&] { return performance.disableSecondary(); }, "POST",
       "sys/replication/performance/secondary/disable"},
      {[&] { return performance.updatePrimary(none); }, "POST",
       "sys/replication/performance/secondary/update-primary"},

      {[&] { return quotas.readConfiguration(); }, "GET", "sys/quotas/config"},
      {[&] { return quotas.configure(none); }, "POST", "sys/quotas/config"},
      {[&] { return quotas.listRateLimits(); }, "LIST",
       "sys/quotas/rate-limit"},
      {[&] { return quotas.readRateLimit(name); }, "GET",
       "sys/quotas/rate-limit/n"},
      {[&] { return quotas.createRateLimit(name, none); }, "POST",
       "sys/quotas/rate-limit/n"},
      {[&] { return quotas.updateRateLimit(name, none); }, "POST",
       "sys/quotas/rate-limit/n"},
      {[&] { return quotas.deleteRateLimit(name); }, "DEL",
       "sys/quotas/rate-limit/n"},
      {[&] { return quotas.listLeaseCounts(); }, "LIST",
       "sys/quotas/lease-count"},
      {[&] { return quotas.readLeaseCount(name); }, "GET",
       "sys/quotas/lease-count/n"},
      {[&] { return quotas.createLeaseCount(name, none); }, "POST",
       "sys/quotas/lease-count/n"},
      {[&] { return quotas.updateLeaseCount(name, none); }, "POST",
       "sys/quotas/lease-count/n"},
      {[&] { return quotas.deleteLeaseCount(name); }, "DEL",
       "sys/quotas/lease-count/n"},

      {[&] { return loggers.read(); }, "GET", "sys/loggers"},
      {[&] { return loggers.read(name); }, "GET", "sys/loggers/n"},
      {[&] { return loggers.update(none); }, "POST", "sys/loggers"},
      {[&] { return loggers.update(name, none); }, "POST", "sys/loggers/n"},
      {[&] { return loggers.revert(); }, "DEL", "sys/loggers"},
      {[&] { return loggers.revert(name); }, "DEL", "sys/loggers/n"},

      {[&] { return lockedUsers.read(); }, "GET", "sys/locked-users"},
      {[&] {
         return lockedUsers.unlock(Vault::Path{"auth_userpass_1"},
                                   Vault::Path{"bob"});
       },
       "POST", "sys/locked-users/auth_userpass_1/unlock/bob"},

      {[&] { return password.list(); }, "LIST", "sys/policies/password/"},
      {[&] { return password.read(name); }, "GET", "sys/policies/password/n"},
      {[&] { return password.create(name, none); }, "PUT",
       "sys/policies/password/n"},
      {[&] { return password.update(name, none); }, "PUT",
       "sys/policies/password/n"},
      {[&] { return password.del(name); }, "DEL", "sys/policies/password/n"},
      {[&] { return password.generate(name); }, "GET",
       "sys/policies/password/n/generate"},

      {[&] { return runtimes.reg(type, name, none); }, "POST",
       "sys/plugins/runtimes/catalog/t/n"},
      {[&] { return runtimes.read(type, name); }, "GET",
       "sys/plugins/runtimes/catalog/t/n"},
      {[&] { return runtimes.del(type, name); }, "DEL",
       "sys/plugins/runtimes/catalog/t/n"},

      {[&] { return managedKeys.list(type); }, "LIST", "sys/managed-keys/t"},
      {[&] { return managedKeys.read(type, name); }, "GET",
       "sys/managed-keys/t/n"},
      {[&] { return managedKeys.create(type, name, none); }, "POST",
       "sys/managed-keys/t/n"},
      {[&] { return managedKeys.update(type, name, none); }, "POST",
       "sys/managed-keys/t/n"},
      {[&] { return managedKeys.del(type, name); }, "DEL",
       "sys/managed-keys/t/n"},
      {[&] { return managedKeys.testSign(type, name, none); }, "POST",
       "sys/managed-keys/t/n/test/sign"},

      {[&] { return sync.configure(none); }, "PATCH", "sys/sync/config"},
      {[&] { return sync.listDestinations(); }, "LIST",
       "sys/sync/destinations"},
      {[&] { return sync.listDestinations(type); }, "LIST",
       "sys/sync/destinations/t"},
      {[&] { return sync.readDestination(type, name); }, "GET",
       "sys/sync/destinations/t/n"},
      {[&] { return sync.createDestination(type, name, none); }, "POST",
       "sys/sync/destinations/t/n"},
      {[&] { return sync.deleteDestination(type, name); }, "DEL",
       "sys/sync/destinations/t/n"},
      {[&] { return sync.readDestinationAssociations(type, name); }, "GET",
       "sys/sync/destinations/t/n/associations"},
      {[&] { return sync.setAssociation(type, name, none); }, "POST",
       "sys/sync/destinations/t/n/associations/set"},
      {[&] { return sync.removeAssociation(type, name, none); }, "POST",
       "sys/sync/destinations/t/n/associations/remove"},
      {[&] { return sync.listAssociations(); }, "LIST",
       "sys/sync/associations"},
      {[&] { return sync.readAssociations(Vault::Path{"kv"}, name); }, "GET",
       "sys/sync/associations/kv/n"},
      {[&] { return sync.createGithubApp(name, none); }, "POST",
       "sys/sync/github-apps/n"},
      {[&] { return sync.readGithubApp(name); }, "GET",
       "sys/sync/github-apps/n"},
      {[&] { return sync.deleteGithubApp(name); }, "DEL",
       "sys/sync/github-apps/n"},
  };

  for (const auto &call : calls) {
    INFO(call.method << " " << call.path);
    REQUIRE(call.call());
    REQUIRE(httpClient.lastMethod() == call.method);
    REQUIRE(httpClient.lastUrl() == url(call.path));
  }
}

TEST_CASE("Sys#query parameters are encoded and sorted") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };

  REQUIRE(Vault::Sys::Counters(vaultClient)
              .activity({{"start_time", "2026-01-01T00:00:00Z"},
                         {"end_time", "2026-06-30T00:00:00Z"},
                         {"limit_namespaces", 5}}));
  REQUIRE(httpClient.lastMethod() == "GET");
  REQUIRE(httpClient.lastUrl() ==
          url("sys/internal/counters/activity") +
              "?end_time=2026-06-30T00%3A00%3A00Z&limit_namespaces=5"
              "&start_time=2026-01-01T00%3A00%3A00Z");

  REQUIRE(Vault::Sys::LockedUsers(vaultClient)
              .read({{"mount_accessor", "auth_userpass_1"}}));
  REQUIRE(httpClient.lastUrl() ==
          url("sys/locked-users") + "?mount_accessor=auth_userpass_1");

  REQUIRE(
      Vault::Sys::PluginRuntimes(vaultClient).list(Vault::Path{"container"}));
  REQUIRE(httpClient.lastMethod() == "LIST");
  REQUIRE(httpClient.lastUrl() ==
          url("sys/plugins/runtimes/catalog") + "?type=container");

  Vault::Sys::Sync sync(vaultClient);
  REQUIRE(sync.deleteDestination(Vault::Path{"gh"}, Vault::Path{"n"},
                                 {{"purge", "true"}}));
  REQUIRE(httpClient.lastMethod() == "DEL");
  REQUIRE(httpClient.lastUrl() ==
          url("sys/sync/destinations/gh/n") + "?purge=true");
  REQUIRE(sync.readAssociatedDestinations(
      {{"mount", "kv/"}, {"secret_name", "a b"}}));
  REQUIRE(httpClient.lastUrl() == url("sys/sync/associations/destinations") +
                                      "?mount=kv%2F&secret_name=a%20b");
}

TEST_CASE("Sys::Rekey#cancel sends the nonce in the DELETE body") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));

  REQUIRE(Vault::Sys::Rekey(vaultClient).cancel({{"nonce", "abc"}}));
  REQUIRE(httpClient.lastMethod() == "DEL");
  REQUIRE(httpClient.lastBody() == R"({"nonce":"abc"})");
}

TEST_CASE("Sys::Raft#restoreSnapshot sends the snapshot as it is") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse(""));

  const std::string snapshot{"\x1f\x8b\x00\x01snap", 8};
  REQUIRE(Vault::Sys::Raft(vaultClient).restoreSnapshot(snapshot));
  REQUIRE(httpClient.lastMethod() == "POST");
  REQUIRE(httpClient.lastBody() == snapshot);
}

TEST_CASE("Sys#remaining /sys endpoints use the documented methods and URLs") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Parameters none{};
  const Vault::Path name{"n"};
  const Vault::Path type{"t"};

  Vault::Sys sys(vaultClient);
  Vault::Sys::License license(vaultClient);
  Vault::Sys::Plugins plugins(vaultClient);
  Vault::Sys::PluginPins pins(vaultClient);
  Vault::Sys::Policies::Rotation rotation(vaultClient);
  Vault::Sys::Raft raft(vaultClient);
  Vault::Sys::GenerateRecoveryToken recoveryToken(vaultClient);
  Vault::Sys::CustomMessages messages(vaultClient);
  Vault::Sys::DefaultAuth defaultAuth(vaultClient);
  Vault::Sys::OAuthResourceServer oauth(vaultClient);

  struct Call {
    std::function<std::optional<std::string>()> call;
    std::string method;
    std::string path;
  };
  const std::vector<Call> calls = {
      {[&] { return sys.reloadPlugin(type, name, none); }, "POST",
       "sys/plugins/reload/t/n"},
      {[&] { return sys.decodeToken(none); }, "POST", "sys/decode-token"},
      {[&] { return sys.readRotationConfiguration(); }, "GET",
       "sys/rotate/config"},
      {[&] { return sys.configureRotation(none); }, "POST",
       "sys/rotate/config"},
      {[&] { return sys.rotationOrphans(); }, "GET", "sys/rotation/orphans"},
      {[&] { return sys.utilizationReport(); }, "GET",
       "sys/utilization-report"},
      {[&] { return sys.listWellKnown(); }, "LIST", "sys/well-known"},
      {[&] { return sys.readWellKnown(name); }, "GET", "sys/well-known/n"},
      {[&] { return sys.activationFlags(); }, "GET", "sys/activation-flags"},
      {[&] { return sys.activateFeature(name); }, "PUT",
       "sys/activation-flags/n/activate"},
      {[&] { return sys.readGroupPolicyApplication(); }, "GET",
       "sys/config/group-policy-application"},
      {[&] { return sys.configureGroupPolicyApplication(none); }, "POST",
       "sys/config/group-policy-application"},
      {[&] { return sys.uiAuthenticatedMessages(); }, "GET",
       "sys/internal/ui/authenticated-messages"},
      {[&] { return sys.uiUnauthenticatedMessages(); }, "GET",
       "sys/internal/ui/unauthenticated-messages"},
      {[&] { return sys.uiFeatureFlags(); }, "GET",
       "sys/internal/ui/feature-flags"},
      {[&] { return sys.uiNamespaces(); }, "GET", "sys/internal/ui/namespaces"},
      {[&] { return sys.uiDefaultAuthMethods(); }, "GET",
       "sys/internal/ui/default-auth-methods"},

      {[&] { return license.status(); }, "GET", "sys/license/status"},

      {[&] { return plugins.list(Vault::Path{"auth"}); }, "LIST",
       "sys/plugins/catalog/auth"},

      {[&] { return pins.list(); }, "GET", "sys/plugins/pins"},
      {[&] { return pins.read(type, name); }, "GET", "sys/plugins/pins/t/n"},
      {[&] { return pins.create(type, name, none); }, "POST",
       "sys/plugins/pins/t/n"},
      {[&] { return pins.update(type, name, none); }, "POST",
       "sys/plugins/pins/t/n"},
      {[&] { return pins.del(type, name); }, "DEL", "sys/plugins/pins/t/n"},

      {[&] { return rotation.read(name); }, "GET", "sys/policies/rotation/n"},
      {[&] { return rotation.create(name, none); }, "POST",
       "sys/policies/rotation/n"},
      {[&] { return rotation.update(name, none); }, "POST",
       "sys/policies/rotation/n"},
      {[&] { return rotation.del(name); }, "DEL", "sys/policies/rotation/n"},

      {[&] { return raft.loadSnapshot("s"); }, "POST",
       "sys/storage/raft/snapshot-load"},
      {[&] { return raft.listLoadedSnapshots(); }, "LIST",
       "sys/storage/raft/snapshot-load"},
      {[&] { return raft.readLoadedSnapshot(name); }, "GET",
       "sys/storage/raft/snapshot-load/n"},
      {[&] { return raft.unloadSnapshot(name); }, "DEL",
       "sys/storage/raft/snapshot-load/n"},

      {[&] { return recoveryToken.read(); }, "GET",
       "sys/generate-recovery-token/attempt"},
      {[&] { return recoveryToken.start(none); }, "PUT",
       "sys/generate-recovery-token/attempt"},
      {[&] { return recoveryToken.cancel(); }, "DEL",
       "sys/generate-recovery-token/attempt"},
      {[&] { return recoveryToken.update(none); }, "PUT",
       "sys/generate-recovery-token/update"},

      {[&] { return messages.list(); }, "LIST",
       "sys/config/ui/custom-messages/"},
      {[&] { return messages.create(none); }, "POST",
       "sys/config/ui/custom-messages/"},
      {[&] { return messages.read(name); }, "GET",
       "sys/config/ui/custom-messages/n"},
      {[&] { return messages.update(name, none); }, "POST",
       "sys/config/ui/custom-messages/n"},
      {[&] { return messages.del(name); }, "DEL",
       "sys/config/ui/custom-messages/n"},

      {[&] { return defaultAuth.list(); }, "LIST",
       "sys/config/ui/login/default-auth"},
      {[&] { return defaultAuth.read(name); }, "GET",
       "sys/config/ui/login/default-auth/n"},
      {[&] { return defaultAuth.create(name, none); }, "POST",
       "sys/config/ui/login/default-auth/n"},
      {[&] { return defaultAuth.update(name, none); }, "POST",
       "sys/config/ui/login/default-auth/n"},
      {[&] { return defaultAuth.del(name); }, "DEL",
       "sys/config/ui/login/default-auth/n"},

      {[&] { return oauth.list(); }, "LIST",
       "sys/config/oauth-resource-server"},
      {[&] { return oauth.read(name); }, "GET",
       "sys/config/oauth-resource-server/n"},
      {[&] { return oauth.readById(name); }, "GET",
       "sys/config/oauth-resource-server/id/n"},
      {[&] { return oauth.create(name, none); }, "POST",
       "sys/config/oauth-resource-server/n"},
      {[&] { return oauth.update(name, none); }, "POST",
       "sys/config/oauth-resource-server/n"},
      {[&] { return oauth.del(name); }, "DEL",
       "sys/config/oauth-resource-server/n"},
      {[&] { return oauth.listAuthorizationDetailsTypes(); }, "LIST",
       "sys/oauth-resource-server/authorization-details-types"},
      {[&] { return oauth.readAuthorizationDetailsTypes(); }, "GET",
       "sys/oauth-resource-server/authorization-details-types"},
      {[&] { return oauth.readAuthorizationDetailsType(type); }, "GET",
       "sys/oauth-resource-server/authorization-details-types/t"},
      {[&] { return oauth.readAuthorizationDetailsTypeSchema(type); }, "GET",
       "sys/oauth-resource-server/authorization-details-types/t/schema"},
      {[&] { return oauth.readProtectedResourceMetadata(); }, "GET",
       "sys/oauth-resource-server/protected-resource-metadata"},
  };

  for (const auto &call : calls) {
    INFO(call.method << " " << call.path);
    REQUIRE(call.call());
    REQUIRE(httpClient.lastMethod() == call.method);
    REQUIRE(httpClient.lastUrl() == url(call.path));
  }
}

TEST_CASE("Sys#remaining endpoints pass query parameters") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Path type{"secret"};
  const Vault::Path name{"kv"};

  Vault::Sys::Plugins plugins(vaultClient);
  REQUIRE(plugins.read(type, name, {{"version", "v1.2.3"}}));
  REQUIRE(httpClient.lastMethod() == "GET");
  REQUIRE(httpClient.lastUrl() ==
          url("sys/plugins/catalog/secret/kv") + "?version=v1.2.3");
  REQUIRE(plugins.del(type, name, {{"version", "v1.2.3"}}));
  REQUIRE(httpClient.lastMethod() == "DEL");
  REQUIRE(httpClient.lastUrl() ==
          url("sys/plugins/catalog/secret/kv") + "?version=v1.2.3");

  REQUIRE(Vault::Sys::UI(vaultClient)
              .read(Vault::Path{"X-Custom"}, {{"multivalue", "true"}}));
  REQUIRE(httpClient.lastUrl() ==
          url("sys/config/ui/headers/X-Custom") + "?multivalue=true");

  REQUIRE(Vault::Sys::CustomMessages(vaultClient)
              .list({{"active", "true"}, {"type", "banner"}}));
  REQUIRE(httpClient.lastMethod() == "LIST");
  REQUIRE(httpClient.lastUrl() ==
          url("sys/config/ui/custom-messages/") + "?active=true&type=banner");

  REQUIRE(Vault::Sys::Raft(vaultClient)
              .unloadSnapshot(Vault::Path{"id"}, {{"force", "true"}}));
  REQUIRE(httpClient.lastMethod() == "DEL");
  REQUIRE(httpClient.lastUrl() ==
          url("sys/storage/raft/snapshot-load/id") + "?force=true");
}

TEST_CASE("Sys#monitor streams the log until the callback stops") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse(""));
  httpClient.SetStream({"one\n", "two\n", "three\n"});
  Vault::Sys sys(vaultClient);

  std::vector<std::string> received;
  REQUIRE(sys.monitor({{"log_level", "debug"}}, [&](const std::string &chunk) {
    received.push_back(chunk);
    return received.size() < 2;
  }));
  REQUIRE(received == std::vector<std::string>{"one\n", "two\n"});
  REQUIRE(httpClient.lastUrl() ==
          vaultClient.getUrl("/v1/", Vault::Path{"sys/monitor"}).value() +
              "?log_level=debug");
}
