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

TEST_CASE("Secrets engines#endpoints use the documented methods and URLs") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Parameters none{};
  Vault::Pki o_Pki(vaultClient);
  Vault::Transit o_Transit(vaultClient);
  Vault::AWS::Secrets o_AWS_Secrets(vaultClient);
  Vault::Azure::Secrets o_Azure_Secrets(vaultClient);
  Vault::AliCloud::Secrets o_AliCloud_Secrets(vaultClient);
  Vault::Consul o_Consul(vaultClient);
  Vault::Database o_Database(vaultClient);
  Vault::GoogleCloud::Secrets o_GoogleCloud_Secrets(vaultClient);
  Vault::GoogleCloudKms o_GoogleCloudKms(vaultClient);
  Vault::MongoDBAtlas o_MongoDBAtlas(vaultClient);
  Vault::Nomad o_Nomad(vaultClient);
  Vault::RabbitMq o_RabbitMq(vaultClient);
  Vault::SSH o_SSH(vaultClient);
  Vault::ActiveDirectory o_ActiveDirectory(vaultClient);
  Vault::OpenLDAP o_OpenLDAP(vaultClient);
  Vault::Kmip o_Kmip(vaultClient);
  Vault::Transform o_Transform(vaultClient);
  Vault::Totp o_Totp(vaultClient);
  Vault::KubernetesSecrets o_KubernetesSecrets(vaultClient);
  Vault::TerraformCloud o_TerraformCloud(vaultClient);
  Vault::KeyManagement o_KeyManagement(vaultClient);
  Vault::Identity::Mfa o_Identity_Mfa(vaultClient);
  Vault::Identity::OidcProvider o_Identity_OidcProvider(vaultClient);

  struct Call {
    std::function<std::optional<std::string>()> call;
    std::string method;
    std::string path;
  };
  const std::vector<Call> calls = {
      {[&] { return o_Pki.readCACertificateDer(); }, "GET", "pki/ca"},
      {[&] { return o_Pki.readCACertificateJson(); }, "GET", "pki/cert/ca"},
      {[&] { return o_Pki.readCACertificateChainJson(); }, "GET",
       "pki/cert/ca_chain"},
      {[&] { return o_Pki.readCertificateDer(Vault::Path{"serial"}); }, "GET",
       "pki/cert/serial/raw"},
      {[&] { return o_Pki.readCertificatePem(Vault::Path{"serial"}); }, "GET",
       "pki/cert/serial/raw/pem"},
      {[&] { return o_Pki.readCrlDer(); }, "GET", "pki/crl"},
      {[&] { return o_Pki.readCrlJson(); }, "GET", "pki/cert/crl"},
      {[&] { return o_Pki.readDeltaCrlDer(); }, "GET", "pki/crl/delta"},
      {[&] { return o_Pki.readDeltaCrlPem(); }, "GET", "pki/crl/delta/pem"},
      {[&] { return o_Pki.readDeltaCrlJson(); }, "GET", "pki/cert/delta-crl"},
      {[&] { return o_Pki.rotateDeltaCrl(); }, "GET", "pki/crl/rotate-delta"},
      {[&] { return o_Pki.readClusterConfiguration(); }, "GET",
       "pki/config/cluster"},
      {[&] { return o_Pki.configureCluster(none); }, "POST",
       "pki/config/cluster"},
      {[&] { return o_Pki.readIssuersConfiguration(); }, "GET",
       "pki/config/issuers"},
      {[&] { return o_Pki.configureIssuers(none); }, "POST",
       "pki/config/issuers"},
      {[&] { return o_Pki.readKeysConfiguration(); }, "GET", "pki/config/keys"},
      {[&] { return o_Pki.configureKeys(none); }, "POST", "pki/config/keys"},
      {[&] { return o_Pki.readAutoTidyConfiguration(); }, "GET",
       "pki/config/auto-tidy"},
      {[&] { return o_Pki.configureAutoTidy(none); }, "POST",
       "pki/config/auto-tidy"},
      {[&] { return o_Pki.readAcmeConfiguration(); }, "GET", "pki/config/acme"},
      {[&] { return o_Pki.configureAcme(none); }, "POST", "pki/config/acme"},
      {[&] { return o_Pki.tidyStatus(); }, "GET", "pki/tidy-status"},
      {[&] { return o_Pki.cancelTidy(); }, "POST", "pki/tidy-cancel"},
      {[&] { return o_Pki.patchRole(Vault::Path{"name"}, none); }, "PATCH",
       "pki/roles/name"},
      {[&] { return o_Pki.signVerbatim(none); }, "POST", "pki/sign-verbatim"},
      {[&] { return o_Pki.revokeWithKey(none); }, "POST",
       "pki/revoke-with-key"},
      {[&] { return o_Pki.listIssuers(); }, "LIST", "pki/issuers"},
      {[&] { return o_Pki.readIssuer(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref"},
      {[&] { return o_Pki.updateIssuer(Vault::Path{"ref"}, none); }, "POST",
       "pki/issuer/ref"},
      {[&] { return o_Pki.patchIssuer(Vault::Path{"ref"}, none); }, "PATCH",
       "pki/issuer/ref"},
      {[&] { return o_Pki.deleteIssuer(Vault::Path{"ref"}); }, "DEL",
       "pki/issuer/ref"},
      {[&] { return o_Pki.readIssuerJson(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref/json"},
      {[&] { return o_Pki.readIssuerDer(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref/der"},
      {[&] { return o_Pki.readIssuerPem(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref/pem"},
      {[&] { return o_Pki.readIssuerCrl(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref/crl"},
      {[&] { return o_Pki.readIssuerCrlDer(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref/crl/der"},
      {[&] { return o_Pki.readIssuerCrlPem(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref/crl/pem"},
      {[&] { return o_Pki.readIssuerDeltaCrl(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref/crl/delta"},
      {[&] { return o_Pki.readIssuerDeltaCrlDer(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref/crl/delta/der"},
      {[&] { return o_Pki.readIssuerDeltaCrlPem(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref/crl/delta/pem"},
      {[&] {
         return o_Pki.issueWithIssuer(Vault::Path{"ref"}, Vault::Path{"role"},
                                      none);
       },
       "POST", "pki/issuer/ref/issue/role"},
      {[&] {
         return o_Pki.signWithIssuer(Vault::Path{"ref"}, Vault::Path{"role"},
                                     none);
       },
       "POST", "pki/issuer/ref/sign/role"},
      {[&] { return o_Pki.signVerbatimWithIssuer(Vault::Path{"ref"}, none); },
       "POST", "pki/issuer/ref/sign-verbatim"},
      {[&] {
         return o_Pki.signVerbatimWithIssuer(Vault::Path{"ref"},
                                             Vault::Path{"role"}, none);
       },
       "POST", "pki/issuer/ref/sign-verbatim/role"},
      {[&] {
         return o_Pki.signIntermediateWithIssuer(Vault::Path{"ref"}, none);
       },
       "POST", "pki/issuer/ref/sign-intermediate"},
      {[&] { return o_Pki.signSelfIssuedWithIssuer(Vault::Path{"ref"}, none); },
       "POST", "pki/issuer/ref/sign-self-issued"},
      {[&] { return o_Pki.revokeIssuer(Vault::Path{"ref"}); }, "POST",
       "pki/issuer/ref/revoke"},
      {[&] { return o_Pki.resignCrls(Vault::Path{"ref"}, none); }, "POST",
       "pki/issuer/ref/resign-crls"},
      {[&] { return o_Pki.signRevocationList(Vault::Path{"ref"}, none); },
       "POST", "pki/issuer/ref/sign-revocation-list"},
      {[&] { return o_Pki.generateRootIssuer(Vault::Path{"type"}, none); },
       "POST", "pki/issuers/generate/root/type"},
      {[&] {
         return o_Pki.generateIntermediateIssuer(Vault::Path{"type"}, none);
       },
       "POST", "pki/issuers/generate/intermediate/type"},
      {[&] { return o_Pki.importIssuerBundle(none); }, "POST",
       "pki/issuers/import/bundle"},
      {[&] { return o_Pki.importIssuerCertificate(none); }, "POST",
       "pki/issuers/import/cert"},
      {[&] { return o_Pki.rotateRoot(Vault::Path{"type"}, none); }, "POST",
       "pki/root/rotate/type"},
      {[&] { return o_Pki.replaceRoot(none); }, "POST", "pki/root/replace"},
      {[&] { return o_Pki.crossSignIntermediate(none); }, "POST",
       "pki/intermediate/cross-sign"},
      {[&] { return o_Pki.listKeys(); }, "LIST", "pki/keys"},
      {[&] { return o_Pki.readKey(Vault::Path{"ref"}); }, "GET", "pki/key/ref"},
      {[&] { return o_Pki.updateKey(Vault::Path{"ref"}, none); }, "POST",
       "pki/key/ref"},
      {[&] { return o_Pki.deleteKey(Vault::Path{"ref"}); }, "DEL",
       "pki/key/ref"},
      {[&] { return o_Pki.generateKey(Vault::Path{"type"}, none); }, "POST",
       "pki/keys/generate/type"},
      {[&] { return o_Pki.importKey(none); }, "POST", "pki/keys/import"},
      {[&] { return o_Pki.exportKey(Vault::Path{"ref"}); }, "POST",
       "pki/keys/ref/export"},
      {[&] { return o_Pki.createEabToken(); }, "POST", "pki/acme/new-eab"},
      {[&] { return o_Pki.listEabTokens(); }, "LIST", "pki/eab"},
      {[&] { return o_Pki.deleteEabToken(Vault::Path{"id"}); }, "DEL",
       "pki/eab/id"},
      {[&] { return o_Pki.listAcmeAccounts(); }, "LIST",
       "pki/acme/mgmt/account/keyid"},
      {[&] { return o_Pki.readAcmeAccount(Vault::Path{"id"}); }, "GET",
       "pki/acme/mgmt/account/keyid/id"},
      {[&] { return o_Pki.updateAcmeAccount(Vault::Path{"id"}, none); }, "POST",
       "pki/acme/mgmt/account/keyid/id"},
      {[&] { return o_Pki.listRevocationQueue(); }, "LIST",
       "pki/certs/revocation-queue"},
      {[&] { return o_Pki.listUnifiedRevoked(); }, "LIST",
       "pki/certs/unified-revoked"},
      {[&] { return o_Pki.readCertificates(none); }, "POST", "pki/batch/certs"},
      {[&] { return o_Pki.listCertificateMetadata(); }, "LIST",
       "pki/cert-metadata"},
      {[&] { return o_Pki.readCertificateMetadata(Vault::Path{"serial"}); },
       "GET", "pki/cert-metadata/serial"},
      {[&] { return o_Pki.createKeyExport(none); }, "POST", "pki/export"},
      {[&] { return o_Pki.listKeyExports(); }, "LIST", "pki/export"},
      {[&] { return o_Pki.readKeyExport(Vault::Path{"id"}); }, "GET",
       "pki/export/id"},
      {[&] { return o_Pki.deleteKeyExport(Vault::Path{"id"}); }, "DEL",
       "pki/export/id"},
      {[&] { return o_Pki.readUnifiedCrl(); }, "GET", "pki/cert/unified-crl"},
      {[&] { return o_Pki.readUnifiedCrlDer(); }, "GET", "pki/unified-crl"},
      {[&] { return o_Pki.readUnifiedCrlPem(); }, "GET", "pki/unified-crl/pem"},
      {[&] { return o_Pki.readUnifiedDeltaCrl(); }, "GET",
       "pki/cert/unified-delta-crl"},
      {[&] { return o_Pki.readUnifiedDeltaCrlDer(); }, "GET",
       "pki/unified-crl/delta"},
      {[&] { return o_Pki.readUnifiedDeltaCrlPem(); }, "GET",
       "pki/unified-crl/delta/pem"},
      {[&] { return o_Pki.readIssuerUnifiedCrl(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref/unified-crl"},
      {[&] { return o_Pki.readIssuerUnifiedCrlDer(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref/unified-crl/der"},
      {[&] { return o_Pki.readIssuerUnifiedCrlPem(Vault::Path{"ref"}); }, "GET",
       "pki/issuer/ref/unified-crl/pem"},
      {[&] { return o_Pki.readIssuerUnifiedDeltaCrl(Vault::Path{"ref"}); },
       "GET", "pki/issuer/ref/unified-crl/delta"},
      {[&] { return o_Pki.readIssuerUnifiedDeltaCrlDer(Vault::Path{"ref"}); },
       "GET", "pki/issuer/ref/unified-crl/delta/der"},
      {[&] { return o_Pki.readIssuerUnifiedDeltaCrlPem(Vault::Path{"ref"}); },
       "GET", "pki/issuer/ref/unified-crl/delta/pem"},
      {[&] { return o_Pki.issueWithExternalPolicy(none); }, "POST",
       "pki/external-policy/issue"},
      {[&] {
         return o_Pki.issueWithExternalPolicy(Vault::Path{"policy"}, none);
       },
       "POST", "pki/external-policy/issue/policy"},
      {[&] { return o_Pki.signWithExternalPolicy(none); }, "POST",
       "pki/external-policy/sign"},
      {[&] {
         return o_Pki.signWithExternalPolicy(Vault::Path{"policy"}, none);
       },
       "POST", "pki/external-policy/sign/policy"},
      {[&] { return o_Pki.signIntermediateWithExternalPolicy(none); }, "POST",
       "pki/external-policy/sign-intermediate"},
      {[&] {
         return o_Pki.signIntermediateWithExternalPolicy(Vault::Path{"policy"},
                                                         none);
       },
       "POST", "pki/external-policy/sign-intermediate/policy"},
      {[&] {
         return o_Pki.issueWithIssuerExternalPolicy(Vault::Path{"ref"}, none);
       },
       "POST", "pki/issuer/ref/external-policy/issue"},
      {[&] {
         return o_Pki.issueWithIssuerExternalPolicy(
             Vault::Path{"ref"}, Vault::Path{"policy"}, none);
       },
       "POST", "pki/issuer/ref/external-policy/issue/policy"},
      {[&] {
         return o_Pki.signWithIssuerExternalPolicy(Vault::Path{"ref"}, none);
       },
       "POST", "pki/issuer/ref/external-policy/sign"},
      {[&] {
         return o_Pki.signWithIssuerExternalPolicy(Vault::Path{"ref"},
                                                   Vault::Path{"policy"}, none);
       },
       "POST", "pki/issuer/ref/external-policy/sign/policy"},
      {[&] {
         return o_Pki.signIntermediateWithIssuerExternalPolicy(
             Vault::Path{"ref"}, none);
       },
       "POST", "pki/issuer/ref/external-policy/sign-intermediate"},
      {[&] {
         return o_Pki.signIntermediateWithIssuerExternalPolicy(
             Vault::Path{"ref"}, Vault::Path{"policy"}, none);
       },
       "POST", "pki/issuer/ref/external-policy/sign-intermediate/policy"},
      {[&] { return o_Pki.readEstConfiguration(); }, "GET", "pki/config/est"},
      {[&] { return o_Pki.configureEst(none); }, "POST", "pki/config/est"},
      {[&] { return o_Pki.readCmpConfiguration(); }, "GET", "pki/config/cmp"},
      {[&] { return o_Pki.configureCmp(none); }, "POST", "pki/config/cmp"},
      {[&] { return o_Pki.readScepConfiguration(); }, "GET", "pki/config/scep"},
      {[&] { return o_Pki.configureScep(none); }, "POST", "pki/config/scep"},
      {[&] { return o_Transit.rotateKey(Vault::Path{"name"}, none); }, "POST",
       "transit/keys/name/rotate"},
      {[&] { return o_Transit.importKey(Vault::Path{"name"}, none); }, "POST",
       "transit/keys/name/import"},
      {[&] { return o_Transit.importKeyVersion(Vault::Path{"name"}, none); },
       "POST", "transit/keys/name/import_version"},
      {[&] { return o_Transit.generateCsr(Vault::Path{"name"}, none); }, "POST",
       "transit/keys/name/csr"},
      {[&] { return o_Transit.setCertificate(Vault::Path{"name"}, none); },
       "POST", "transit/keys/name/set-certificate"},
      {[&] { return o_Transit.readWrappingKey(); }, "GET",
       "transit/wrapping_key"},
      {[&] {
         return o_Transit.byokExport(Vault::Path{"destination"},
                                     Vault::Path{"source"});
       },
       "GET", "transit/byok-export/destination/source"},
      {[&] {
         return o_Transit.byokExport(Vault::Path{"destination"},
                                     Vault::Path{"source"},
                                     Vault::Path{"version"});
       },
       "GET", "transit/byok-export/destination/source/version"},
      {[&] { return o_Transit.readKeysConfiguration(); }, "GET",
       "transit/config/keys"},
      {[&] { return o_Transit.configureKeys(none); }, "POST",
       "transit/config/keys"},
      {[&] {
         return o_Transit.generateDataKeys(Vault::Path{"type"},
                                           Vault::Path{"name"}, none);
       },
       "POST", "transit/datakeys/type/name"},
      {[&] {
         return o_Transit.generateDerivedKeys(Vault::Path{"type"},
                                              Vault::Path{"name"}, none);
       },
       "POST", "transit/derivedkeys/type/name"},
      {[&] {
         return o_Transit.generateRandomBytes(Vault::Path{"source"}, none);
       },
       "POST", "transit/random/source"},
      {[&] { return o_Transit.hash(none); }, "POST", "transit/hash"},
      {[&] { return o_Transit.hmac(Vault::Path{"name"}, none); }, "POST",
       "transit/hmac/name"},
      {[&] { return o_Transit.restore(none); }, "POST", "transit/restore"},
      {[&] { return o_Transit.cmac(Vault::Path{"name"}, none); }, "POST",
       "transit/cmac/name"},
      {[&] { return o_Transit.rotateKeyAlgorithm(Vault::Path{"name"}, none); },
       "POST", "transit/keys/name/algorithm"},
      {[&] {
         return o_Transit.readKeyVersion(Vault::Path{"name"},
                                         Vault::Path{"version"});
       },
       "GET", "transit/keys/name/version"},
      {[&] {
         return o_AWS_Secrets.generateCredentials(Vault::Path{"name"}, none);
       },
       "POST", "aws/creds/name"},
      {[&] {
         return o_AWS_Secrets.createStaticRole(Vault::Path{"name"}, none);
       },
       "POST", "aws/static-roles/name"},
      {[&] {
         return o_AWS_Secrets.updateStaticRole(Vault::Path{"name"}, none);
       },
       "POST", "aws/static-roles/name"},
      {[&] { return o_AWS_Secrets.readStaticRole(Vault::Path{"name"}); }, "GET",
       "aws/static-roles/name"},
      {[&] { return o_AWS_Secrets.listStaticRoles(); }, "LIST",
       "aws/static-roles"},
      {[&] { return o_AWS_Secrets.deleteStaticRole(Vault::Path{"name"}); },
       "DEL", "aws/static-roles/name"},
      {[&] { return o_AWS_Secrets.readStaticCredentials(Vault::Path{"name"}); },
       "GET", "aws/static-creds/name"},
      {[&] { return o_Azure_Secrets.readRole(Vault::Path{"name"}); }, "GET",
       "azure/roles/name"},
      {[&] { return o_Azure_Secrets.deleteRole(Vault::Path{"name"}); }, "DEL",
       "azure/roles/name"},
      {[&] { return o_Azure_Secrets.rotateRoot(); }, "POST",
       "azure/rotate-root"},
      {[&] {
         return o_Azure_Secrets.createStaticRole(Vault::Path{"name"}, none);
       },
       "POST", "azure/static-roles/name"},
      {[&] {
         return o_Azure_Secrets.updateStaticRole(Vault::Path{"name"}, none);
       },
       "POST", "azure/static-roles/name"},
      {[&] {
         return o_Azure_Secrets.importStaticRole(Vault::Path{"name"}, none);
       },
       "POST", "azure/static-roles/name/import"},
      {[&] { return o_Azure_Secrets.readStaticRole(Vault::Path{"name"}); },
       "GET", "azure/static-roles/name"},
      {[&] { return o_Azure_Secrets.listStaticRoles(); }, "LIST",
       "azure/static-roles"},
      {[&] { return o_Azure_Secrets.deleteStaticRole(Vault::Path{"name"}); },
       "DEL", "azure/static-roles/name"},
      {[&] {
         return o_Azure_Secrets.readStaticCredentials(Vault::Path{"name"});
       },
       "GET", "azure/static-creds/name"},
      {[&] {
         return o_Azure_Secrets.generateStaticCredentialsToken(
             Vault::Path{"name"}, none);
       },
       "POST", "azure/static-creds/name/token"},
      {[&] { return o_Azure_Secrets.rotateRole(Vault::Path{"name"}); }, "POST",
       "azure/rotate-role/name"},
      {[&] { return o_AliCloud_Secrets.deleteConfig(); }, "DEL",
       "alicloud/config"},
      {[&] { return o_Consul.readConfiguration(); }, "GET",
       "consul/config/access"},
      {[&] { return o_Database.reloadPlugin(Vault::Path{"plugin"}); }, "POST",
       "database/reload/plugin"},
      {[&] { return o_Database.updateRole(Vault::Path{"name"}, none); }, "POST",
       "database/roles/name"},
      {[&] { return o_Database.updateStaticRole(Vault::Path{"name"}, none); },
       "POST", "database/static-roles/name"},
      {[&] {
         return o_GoogleCloud_Secrets.generateRolesetToken(Vault::Path{"name"});
       },
       "GET", "gcp/roleset/name/token"},
      {[&] {
         return o_GoogleCloud_Secrets.generateRolesetKey(Vault::Path{"name"},
                                                         none);
       },
       "POST", "gcp/roleset/name/key"},
      {[&] {
         return o_GoogleCloud_Secrets.createStaticAccount(Vault::Path{"name"},
                                                          none);
       },
       "POST", "gcp/static-account/name"},
      {[&] {
         return o_GoogleCloud_Secrets.updateStaticAccount(Vault::Path{"name"},
                                                          none);
       },
       "POST", "gcp/static-account/name"},
      {[&] {
         return o_GoogleCloud_Secrets.readStaticAccount(Vault::Path{"name"});
       },
       "GET", "gcp/static-account/name"},
      {[&] { return o_GoogleCloud_Secrets.listStaticAccounts(); }, "LIST",
       "gcp/static-accounts"},
      {[&] {
         return o_GoogleCloud_Secrets.deleteStaticAccount(Vault::Path{"name"});
       },
       "DEL", "gcp/static-account/name"},
      {[&] {
         return o_GoogleCloud_Secrets.rotateStaticAccountKey(
             Vault::Path{"name"});
       },
       "POST", "gcp/static-account/name/rotate-key"},
      {[&] {
         return o_GoogleCloud_Secrets.generateStaticAccountToken(
             Vault::Path{"name"});
       },
       "GET", "gcp/static-account/name/token"},
      {[&] {
         return o_GoogleCloud_Secrets.generateStaticAccountKey(
             Vault::Path{"name"}, none);
       },
       "POST", "gcp/static-account/name/key"},
      {[&] {
         return o_GoogleCloud_Secrets.createImpersonatedAccount(
             Vault::Path{"name"}, none);
       },
       "POST", "gcp/impersonated-account/name"},
      {[&] {
         return o_GoogleCloud_Secrets.updateImpersonatedAccount(
             Vault::Path{"name"}, none);
       },
       "POST", "gcp/impersonated-account/name"},
      {[&] {
         return o_GoogleCloud_Secrets.readImpersonatedAccount(
             Vault::Path{"name"});
       },
       "GET", "gcp/impersonated-account/name"},
      {[&] { return o_GoogleCloud_Secrets.listImpersonatedAccounts(); }, "LIST",
       "gcp/impersonated-accounts"},
      {[&] {
         return o_GoogleCloud_Secrets.deleteImpersonatedAccount(
             Vault::Path{"name"});
       },
       "DEL", "gcp/impersonated-account/name"},
      {[&] {
         return o_GoogleCloud_Secrets.generateImpersonatedAccountToken(
             Vault::Path{"name"});
       },
       "GET", "gcp/impersonated-account/name/token"},
      {[&] { return o_GoogleCloudKms.readPublicKey(Vault::Path{"key"}); },
       "GET", "gcpkms/pubkey/key"},
      {[&] { return o_MongoDBAtlas.readConfiguration(); }, "GET",
       "mongodbatlas/config"},
      {[&] { return o_Nomad.deleteAccessConfiguration(); }, "DEL",
       "nomad/config/access"},
      {[&] { return o_RabbitMq.readLeaseConfiguration(); }, "GET",
       "rabbitmq/config/lease"},
      {[&] { return o_RabbitMq.updateRole(Vault::Path{"name"}, none); }, "POST",
       "rabbitmq/roles/name"},
      {[&] { return o_RabbitMq.listRoles(); }, "LIST", "rabbitmq/roles"},
      {[&] { return o_SSH.readCAConfiguration(); }, "GET", "ssh/config/ca"},
      {[&] { return o_SSH.issue(Vault::Path{"role"}, none); }, "POST",
       "ssh/issue/role"},
      {[&] { return o_SSH.tidyDynamicKeys(); }, "DEL", "ssh/tidy/dynamic-keys"},
      {[&] { return o_ActiveDirectory.rotateRole(Vault::Path{"name"}); },
       "POST", "ad/rotate-role/name"},
      {[&] { return o_OpenLDAP.updateStaticRole(Vault::Path{"name"}, none); },
       "POST", "openldap/static-role/name"},
      {[&] { return o_OpenLDAP.createRole(Vault::Path{"name"}, none); }, "POST",
       "openldap/role/name"},
      {[&] { return o_OpenLDAP.updateRole(Vault::Path{"name"}, none); }, "POST",
       "openldap/role/name"},
      {[&] { return o_OpenLDAP.readRole(Vault::Path{"name"}); }, "GET",
       "openldap/role/name"},
      {[&] { return o_OpenLDAP.listRoles(); }, "LIST", "openldap/role"},
      {[&] { return o_OpenLDAP.deleteRole(Vault::Path{"name"}); }, "DEL",
       "openldap/role/name"},
      {[&] { return o_OpenLDAP.generateCredentials(Vault::Path{"name"}); },
       "GET", "openldap/creds/name"},
      {[&] { return o_OpenLDAP.listLibrarySets(); }, "LIST",
       "openldap/library"},
      {[&] { return o_OpenLDAP.createLibrarySet(Vault::Path{"name"}, none); },
       "POST", "openldap/library/name"},
      {[&] { return o_OpenLDAP.updateLibrarySet(Vault::Path{"name"}, none); },
       "POST", "openldap/library/name"},
      {[&] { return o_OpenLDAP.readLibrarySet(Vault::Path{"name"}); }, "GET",
       "openldap/library/name"},
      {[&] { return o_OpenLDAP.deleteLibrarySet(Vault::Path{"name"}); }, "DEL",
       "openldap/library/name"},
      {[&] { return o_OpenLDAP.checkOut(Vault::Path{"name"}, none); }, "POST",
       "openldap/library/name/check-out"},
      {[&] { return o_OpenLDAP.checkIn(Vault::Path{"name"}, none); }, "POST",
       "openldap/library/name/check-in"},
      {[&] { return o_OpenLDAP.manageCheckIn(Vault::Path{"name"}, none); },
       "POST", "openldap/library/manage/name/check-in"},
      {[&] { return o_OpenLDAP.readLibrarySetStatus(Vault::Path{"name"}); },
       "GET", "openldap/library/name/status"},
      {[&] { return o_OpenLDAP.unlockStaticRole(Vault::Path{"name"}); }, "PUT",
       "openldap/static-role/name/unlock"},
      {[&] { return o_OpenLDAP.readStaticMigration(none); }, "GET",
       "openldap/static-migration"},
      {[&] { return o_OpenLDAP.startStaticMigration(none); }, "POST",
       "openldap/static-migration"},
      {[&] { return o_OpenLDAP.stopStaticMigration(); }, "POST",
       "openldap/static-migration/stop"},
      {[&] { return o_OpenLDAP.runHealthCheck(); }, "POST",
       "openldap/config/health-check/exec"},
      {[&] { return o_OpenLDAP.readLastHealthCheck(); }, "GET",
       "openldap/config/health-check/last"},
      {[&] { return o_OpenLDAP.runStaticRoleHealthCheck(Vault::Path{"name"}); },
       "POST", "openldap/static-role/name/health-check/exec"},
      {[&] {
         return o_OpenLDAP.readLastStaticRoleHealthCheck(Vault::Path{"name"});
       },
       "GET", "openldap/static-role/name/health-check/last"},
      {[&] {
         return o_Kmip.lookupCredential(Vault::Path{"scope"},
                                        Vault::Path{"role"}, none);
       },
       "GET", "kmip/scope/scope/role/role/credential/lookup"},
      {[&] { return o_Kmip.deleteScope(Vault::Path{"scope"}, none); }, "DEL",
       "kmip/scope/scope"},
      {[&] { return o_Kmip.readCa(Vault::Path{"name"}); }, "GET",
       "kmip/ca/name"},
      {[&] { return o_Kmip.generateCa(Vault::Path{"name"}, none); }, "POST",
       "kmip/ca/name/generate"},
      {[&] { return o_Kmip.importCa(Vault::Path{"name"}, none); }, "POST",
       "kmip/ca/name/import"},
      {[&] { return o_Kmip.updateCa(Vault::Path{"name"}, none); }, "POST",
       "kmip/ca/name"},
      {[&] { return o_Kmip.listCas(); }, "LIST", "kmip/ca"},
      {[&] { return o_Kmip.deleteCa(Vault::Path{"name"}); }, "DEL",
       "kmip/ca/name"},
      {[&] { return o_Kmip.createListener(Vault::Path{"name"}, none); }, "POST",
       "kmip/listener/name"},
      {[&] { return o_Kmip.updateListener(Vault::Path{"name"}, none); }, "POST",
       "kmip/listener/name"},
      {[&] { return o_Kmip.readListener(Vault::Path{"name"}); }, "GET",
       "kmip/listener/name"},
      {[&] { return o_Kmip.listListeners(); }, "LIST", "kmip/listener"},
      {[&] { return o_Kmip.deleteListener(Vault::Path{"name"}); }, "DEL",
       "kmip/listener/name"},
      {[&] { return o_Kmip.listTemplates(); }, "LIST", "kmip/template"},
      {[&] { return o_Kmip.readTemplate(Vault::Path{"name"}); }, "GET",
       "kmip/template/name"},
      {[&] {
         return o_Transform.decode(Vault::Path{"role"}, Vault::Path{"format"},
                                   none);
       },
       "POST", "transform/decode/role/format"},
      {[&] { return o_Transform.lookupTokens(Vault::Path{"role"}, none); },
       "POST", "transform/tokens/role"},
      {[&] { return o_Transform.deleteTokens(Vault::Path{"role"}, none); },
       "DEL", "transform/tokens/role"},
      {[&] { return o_Transform.deleteTokenized(Vault::Path{"role"}, none); },
       "DEL", "transform/tokenized/role"},
      {[&] { return o_Transform.rewrap(Vault::Path{"role"}, none); }, "POST",
       "transform/rewrap/role"},
      {[&] { return o_Transform.readWrappingKey(); }, "GET",
       "transform/wrapping_key"},
      {[&] {
         return o_Transform.importFPETransformation(Vault::Path{"name"}, none);
       },
       "POST", "transform/transformations/fpe/name/import"},
      {[&] {
         return o_Transform.importTokenizationTransformation(
             Vault::Path{"name"}, none);
       },
       "POST", "transform/transformations/tokenization/name/import"},
      {[&] {
         return o_Transform.importTokenizationTransformationVersion(
             Vault::Path{"name"}, none);
       },
       "POST", "transform/transformations/tokenization/name/import_version"},
      {[&] {
         return o_Transform.snapshotTokenization(Vault::Path{"name"}, none);
       },
       "POST", "transform/transformations/tokenization/snapshot/name"},
      {[&] {
         return o_Transform.restoreTokenization(Vault::Path{"name"}, none);
       },
       "POST", "transform/transformations/tokenization/restore/name"},
      {[&] {
         return o_Transform.exportDecodedTokenization(Vault::Path{"name"},
                                                      none);
       },
       "POST", "transform/transformations/tokenization/export-decoded/name"},
      {[&] { return o_Transform.listTokenizationKeys(); }, "LIST",
       "transform/tokenization/keys"},
      {[&] { return o_Transform.readTokenizationKey(Vault::Path{"name"}); },
       "GET", "transform/tokenization/keys/name"},
      {[&] {
         return o_Transform.configureTokenizationKey(Vault::Path{"name"}, none);
       },
       "POST", "transform/tokenization/keys/name/config"},
      {[&] { return o_Transform.rotateTokenizationKey(Vault::Path{"name"}); },
       "POST", "transform/tokenization/keys/name/rotate"},
      {[&] {
         return o_Transform.trimTokenizationKey(Vault::Path{"name"}, none);
       },
       "POST", "transform/tokenization/keys/name/trim"},
      {[&] { return o_KubernetesSecrets.check(); }, "GET", "kubernetes/check"},
      {[&] { return o_KubernetesSecrets.configure(none); }, "POST",
       "kubernetes/config"},
      {[&] { return o_KubernetesSecrets.readConfiguration(); }, "GET",
       "kubernetes/config"},
      {[&] { return o_KubernetesSecrets.deleteConfiguration(); }, "DEL",
       "kubernetes/config"},
      {[&] {
         return o_KubernetesSecrets.createRole(Vault::Path{"name"}, none);
       },
       "POST", "kubernetes/roles/name"},
      {[&] {
         return o_KubernetesSecrets.updateRole(Vault::Path{"name"}, none);
       },
       "POST", "kubernetes/roles/name"},
      {[&] { return o_KubernetesSecrets.readRole(Vault::Path{"name"}); }, "GET",
       "kubernetes/roles/name"},
      {[&] { return o_KubernetesSecrets.listRoles(); }, "LIST",
       "kubernetes/roles"},
      {[&] { return o_KubernetesSecrets.deleteRole(Vault::Path{"name"}); },
       "DEL", "kubernetes/roles/name"},
      {[&] {
         return o_KubernetesSecrets.generateCredentials(Vault::Path{"name"},
                                                        none);
       },
       "POST", "kubernetes/creds/name"},
      {[&] { return o_TerraformCloud.configure(none); }, "POST",
       "terraform/config"},
      {[&] { return o_TerraformCloud.readConfiguration(); }, "GET",
       "terraform/config"},
      {[&] { return o_TerraformCloud.deleteConfiguration(); }, "DEL",
       "terraform/config"},
      {[&] { return o_TerraformCloud.rotateRoot(); }, "POST",
       "terraform/rotate-root"},
      {[&] { return o_TerraformCloud.createRole(Vault::Path{"name"}, none); },
       "POST", "terraform/role/name"},
      {[&] { return o_TerraformCloud.updateRole(Vault::Path{"name"}, none); },
       "POST", "terraform/role/name"},
      {[&] { return o_TerraformCloud.readRole(Vault::Path{"name"}); }, "GET",
       "terraform/role/name"},
      {[&] { return o_TerraformCloud.listRoles(); }, "LIST", "terraform/role"},
      {[&] { return o_TerraformCloud.deleteRole(Vault::Path{"name"}); }, "DEL",
       "terraform/role/name"},
      {[&] { return o_TerraformCloud.rotateRole(Vault::Path{"name"}); }, "POST",
       "terraform/rotate-role/name"},
      {[&] {
         return o_TerraformCloud.generateCredentials(Vault::Path{"name"});
       },
       "GET", "terraform/creds/name"},
      {[&] { return o_KeyManagement.createKey(Vault::Path{"name"}, none); },
       "POST", "keymgmt/key/name"},
      {[&] { return o_KeyManagement.updateKey(Vault::Path{"name"}, none); },
       "POST", "keymgmt/key/name"},
      {[&] { return o_KeyManagement.readKey(Vault::Path{"name"}); }, "GET",
       "keymgmt/key/name"},
      {[&] { return o_KeyManagement.listKeys(); }, "LIST", "keymgmt/key"},
      {[&] { return o_KeyManagement.deleteKey(Vault::Path{"name"}); }, "DEL",
       "keymgmt/key/name"},
      {[&] { return o_KeyManagement.rotateKey(Vault::Path{"name"}); }, "POST",
       "keymgmt/key/name/rotate"},
      {[&] { return o_KeyManagement.listKeyProviders(Vault::Path{"name"}); },
       "LIST", "keymgmt/key/name/kms"},
      {[&] {
         return o_KeyManagement.createProvider(Vault::Path{"name"}, none);
       },
       "POST", "keymgmt/kms/name"},
      {[&] {
         return o_KeyManagement.updateProvider(Vault::Path{"name"}, none);
       },
       "POST", "keymgmt/kms/name"},
      {[&] { return o_KeyManagement.readProvider(Vault::Path{"name"}); }, "GET",
       "keymgmt/kms/name"},
      {[&] { return o_KeyManagement.listProviders(); }, "LIST", "keymgmt/kms"},
      {[&] { return o_KeyManagement.deleteProvider(Vault::Path{"name"}); },
       "DEL", "keymgmt/kms/name"},
      {[&] {
         return o_KeyManagement.distributeKey(Vault::Path{"name"},
                                              Vault::Path{"key"}, none);
       },
       "POST", "keymgmt/kms/name/key/key"},
      {[&] {
         return o_KeyManagement.readDistributedKey(Vault::Path{"name"},
                                                   Vault::Path{"key"});
       },
       "GET", "keymgmt/kms/name/key/key"},
      {[&] { return o_KeyManagement.listDistributedKeys(Vault::Path{"name"}); },
       "LIST", "keymgmt/kms/name/key"},
      {[&] {
         return o_KeyManagement.removeDistributedKey(Vault::Path{"name"},
                                                     Vault::Path{"key"});
       },
       "DEL", "keymgmt/kms/name/key/key"},
      {[&] { return o_Identity_Mfa.listMethods(); }, "LIST",
       "identity/mfa/method"},
      {[&] { return o_Identity_Mfa.readMethod(Vault::Path{"id"}); }, "GET",
       "identity/mfa/method/id"},
      {[&] { return o_Identity_Mfa.listMethods(Vault::Path{"type"}); }, "LIST",
       "identity/mfa/method/type"},
      {[&] { return o_Identity_Mfa.createMethod(Vault::Path{"type"}, none); },
       "POST", "identity/mfa/method/type"},
      {[&] {
         return o_Identity_Mfa.readMethod(Vault::Path{"type"},
                                          Vault::Path{"id"});
       },
       "GET", "identity/mfa/method/type/id"},
      {[&] {
         return o_Identity_Mfa.updateMethod(Vault::Path{"type"},
                                            Vault::Path{"id"}, none);
       },
       "POST", "identity/mfa/method/type/id"},
      {[&] {
         return o_Identity_Mfa.deleteMethod(Vault::Path{"type"},
                                            Vault::Path{"id"});
       },
       "DEL", "identity/mfa/method/type/id"},
      {[&] { return o_Identity_Mfa.generateTotp(none); }, "POST",
       "identity/mfa/method/totp/generate"},
      {[&] { return o_Identity_Mfa.adminGenerateTotp(none); }, "POST",
       "identity/mfa/method/totp/admin-generate"},
      {[&] { return o_Identity_Mfa.adminDestroyTotp(none); }, "POST",
       "identity/mfa/method/totp/admin-destroy"},
      {[&] { return o_Identity_Mfa.listLoginEnforcements(); }, "LIST",
       "identity/mfa/login-enforcement"},
      {[&] { return o_Identity_Mfa.readLoginEnforcement(Vault::Path{"name"}); },
       "GET", "identity/mfa/login-enforcement/name"},
      {[&] {
         return o_Identity_Mfa.createLoginEnforcement(Vault::Path{"name"},
                                                      none);
       },
       "POST", "identity/mfa/login-enforcement/name"},
      {[&] {
         return o_Identity_Mfa.updateLoginEnforcement(Vault::Path{"name"},
                                                      none);
       },
       "POST", "identity/mfa/login-enforcement/name"},
      {[&] {
         return o_Identity_Mfa.deleteLoginEnforcement(Vault::Path{"name"});
       },
       "DEL", "identity/mfa/login-enforcement/name"},
      {[&] {
         return o_Identity_OidcProvider.createProvider(Vault::Path{"name"},
                                                       none);
       },
       "POST", "identity/oidc/provider/name"},
      {[&] {
         return o_Identity_OidcProvider.updateProvider(Vault::Path{"name"},
                                                       none);
       },
       "POST", "identity/oidc/provider/name"},
      {[&] {
         return o_Identity_OidcProvider.readProvider(Vault::Path{"name"});
       },
       "GET", "identity/oidc/provider/name"},
      {[&] { return o_Identity_OidcProvider.listProviders(); }, "LIST",
       "identity/oidc/provider"},
      {[&] {
         return o_Identity_OidcProvider.deleteProvider(Vault::Path{"name"});
       },
       "DEL", "identity/oidc/provider/name"},
      {[&] {
         return o_Identity_OidcProvider.createScope(Vault::Path{"name"}, none);
       },
       "POST", "identity/oidc/scope/name"},
      {[&] {
         return o_Identity_OidcProvider.updateScope(Vault::Path{"name"}, none);
       },
       "POST", "identity/oidc/scope/name"},
      {[&] { return o_Identity_OidcProvider.readScope(Vault::Path{"name"}); },
       "GET", "identity/oidc/scope/name"},
      {[&] { return o_Identity_OidcProvider.listScopes(); }, "LIST",
       "identity/oidc/scope"},
      {[&] { return o_Identity_OidcProvider.deleteScope(Vault::Path{"name"}); },
       "DEL", "identity/oidc/scope/name"},
      {[&] {
         return o_Identity_OidcProvider.createClient(Vault::Path{"name"}, none);
       },
       "POST", "identity/oidc/client/name"},
      {[&] {
         return o_Identity_OidcProvider.updateClient(Vault::Path{"name"}, none);
       },
       "POST", "identity/oidc/client/name"},
      {[&] { return o_Identity_OidcProvider.readClient(Vault::Path{"name"}); },
       "GET", "identity/oidc/client/name"},
      {[&] { return o_Identity_OidcProvider.listClients(); }, "LIST",
       "identity/oidc/client"},
      {[&] {
         return o_Identity_OidcProvider.deleteClient(Vault::Path{"name"});
       },
       "DEL", "identity/oidc/client/name"},
      {[&] {
         return o_Identity_OidcProvider.createAssignment(Vault::Path{"name"},
                                                         none);
       },
       "POST", "identity/oidc/assignment/name"},
      {[&] {
         return o_Identity_OidcProvider.updateAssignment(Vault::Path{"name"},
                                                         none);
       },
       "POST", "identity/oidc/assignment/name"},
      {[&] {
         return o_Identity_OidcProvider.readAssignment(Vault::Path{"name"});
       },
       "GET", "identity/oidc/assignment/name"},
      {[&] { return o_Identity_OidcProvider.listAssignments(); }, "LIST",
       "identity/oidc/assignment"},
      {[&] {
         return o_Identity_OidcProvider.deleteAssignment(Vault::Path{"name"});
       },
       "DEL", "identity/oidc/assignment/name"},
      {[&] { return o_Identity_OidcProvider.listProviders(none); }, "LIST",
       "identity/oidc/provider"},
      {[&] {
         return o_Identity_OidcProvider.readProviderOpenIdConfiguration(
             Vault::Path{"name"});
       },
       "GET", "identity/oidc/provider/name/.well-known/openid-configuration"},
      {[&] {
         return o_Identity_OidcProvider.readProviderKeys(Vault::Path{"name"});
       },
       "GET", "identity/oidc/provider/name/.well-known/keys"},
  };

  for (const auto &call : calls) {
    INFO(call.method << " " << call.path);
    REQUIRE(call.call());
    REQUIRE(httpClient.lastMethod() == call.method);
    REQUIRE(httpClient.lastUrl() == url(call.path));
  }
}

TEST_CASE("Secrets engines#take a custom mount path") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Parameters none{};
  // Leading and trailing slashes on the mount are ignored.
  const Vault::SecretMount mount{"/team/engine/"};
  {
    Vault::Transit m_Transit(vaultClient, mount);
    REQUIRE(m_Transit.rotateKey(Vault::Path{"name"}, none));
    REQUIRE(httpClient.lastUrl() == url("team/engine/keys/name/rotate"));
  }
  {
    Vault::AWS::Secrets m_AWS_Secrets(vaultClient, mount);
    REQUIRE(m_AWS_Secrets.generateCredentials(Vault::Path{"name"}, none));
    REQUIRE(httpClient.lastUrl() == url("team/engine/creds/name"));
  }
  {
    Vault::Azure::Secrets m_Azure_Secrets(vaultClient, mount);
    REQUIRE(m_Azure_Secrets.readRole(Vault::Path{"name"}));
    REQUIRE(httpClient.lastUrl() == url("team/engine/roles/name"));
  }
  {
    Vault::AliCloud::Secrets m_AliCloud_Secrets(vaultClient, mount);
    REQUIRE(m_AliCloud_Secrets.deleteConfig());
    REQUIRE(httpClient.lastUrl() == url("team/engine/config"));
  }
  {
    Vault::Consul m_Consul(vaultClient, mount);
    REQUIRE(m_Consul.readConfiguration());
    REQUIRE(httpClient.lastUrl() == url("team/engine/config/access"));
  }
  {
    Vault::Database m_Database(vaultClient, mount);
    REQUIRE(m_Database.reloadPlugin(Vault::Path{"plugin"}));
    REQUIRE(httpClient.lastUrl() == url("team/engine/reload/plugin"));
  }
  {
    Vault::GoogleCloud::Secrets m_GoogleCloud_Secrets(vaultClient, mount);
    REQUIRE(m_GoogleCloud_Secrets.generateRolesetToken(Vault::Path{"name"}));
    REQUIRE(httpClient.lastUrl() == url("team/engine/roleset/name/token"));
  }
  {
    Vault::GoogleCloudKms m_GoogleCloudKms(vaultClient, mount);
    REQUIRE(m_GoogleCloudKms.readPublicKey(Vault::Path{"key"}));
    REQUIRE(httpClient.lastUrl() == url("team/engine/pubkey/key"));
  }
  {
    Vault::MongoDBAtlas m_MongoDBAtlas(vaultClient, mount);
    REQUIRE(m_MongoDBAtlas.readConfiguration());
    REQUIRE(httpClient.lastUrl() == url("team/engine/config"));
  }
  {
    Vault::Nomad m_Nomad(vaultClient, mount);
    REQUIRE(m_Nomad.deleteAccessConfiguration());
    REQUIRE(httpClient.lastUrl() == url("team/engine/config/access"));
  }
  {
    Vault::RabbitMq m_RabbitMq(vaultClient, mount);
    REQUIRE(m_RabbitMq.readLeaseConfiguration());
    REQUIRE(httpClient.lastUrl() == url("team/engine/config/lease"));
  }
  {
    Vault::SSH m_SSH(vaultClient, mount);
    REQUIRE(m_SSH.readCAConfiguration());
    REQUIRE(httpClient.lastUrl() == url("team/engine/config/ca"));
  }
  {
    Vault::ActiveDirectory m_ActiveDirectory(vaultClient, mount);
    REQUIRE(m_ActiveDirectory.rotateRole(Vault::Path{"name"}));
    REQUIRE(httpClient.lastUrl() == url("team/engine/rotate-role/name"));
  }
  {
    Vault::OpenLDAP m_OpenLDAP(vaultClient, mount);
    REQUIRE(m_OpenLDAP.updateStaticRole(Vault::Path{"name"}, none));
    REQUIRE(httpClient.lastUrl() == url("team/engine/static-role/name"));
  }
  {
    Vault::Kmip m_Kmip(vaultClient, mount);
    REQUIRE(m_Kmip.lookupCredential(Vault::Path{"scope"}, Vault::Path{"role"},
                                    none));
    REQUIRE(httpClient.lastUrl() ==
            url("team/engine/scope/scope/role/role/credential/lookup"));
  }
  {
    Vault::Transform m_Transform(vaultClient, mount);
    REQUIRE(
        m_Transform.decode(Vault::Path{"role"}, Vault::Path{"format"}, none));
    REQUIRE(httpClient.lastUrl() == url("team/engine/decode/role/format"));
  }
  {
    Vault::KubernetesSecrets m_KubernetesSecrets(vaultClient, mount);
    REQUIRE(m_KubernetesSecrets.check());
    REQUIRE(httpClient.lastUrl() == url("team/engine/check"));
  }
  {
    Vault::TerraformCloud m_TerraformCloud(vaultClient, mount);
    REQUIRE(m_TerraformCloud.configure(none));
    REQUIRE(httpClient.lastUrl() == url("team/engine/config"));
  }
  {
    Vault::KeyManagement m_KeyManagement(vaultClient, mount);
    REQUIRE(m_KeyManagement.createKey(Vault::Path{"name"}, none));
    REQUIRE(httpClient.lastUrl() == url("team/engine/key/name"));
  }
}

TEST_CASE("Secrets engines#requests that went to the wrong path") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Parameters none{};
  const Vault::Path name{"n"};

  // The base URL was joined to the path without a slash.
  REQUIRE(Vault::SSH(vaultClient).readRole(name));
  REQUIRE(httpClient.lastUrl() == url("ssh/roles/n"));
  Vault::AliCloud::Secrets alicloud(vaultClient);
  REQUIRE(alicloud.readConfig());
  REQUIRE(httpClient.lastUrl() == url("alicloud/config"));
  REQUIRE(alicloud.listRoles());
  REQUIRE(httpClient.lastMethod() == "LIST");
  REQUIRE(httpClient.lastUrl() == url("alicloud/role"));

  REQUIRE(Vault::Nomad(vaultClient).configureLease(none));
  REQUIRE(httpClient.lastUrl() == url("nomad/config/lease"));

  Vault::OpenLDAP ldap(vaultClient);
  REQUIRE(ldap.listStaticRoles());
  REQUIRE(httpClient.lastMethod() == "LIST");
  REQUIRE(httpClient.lastUrl() == url("openldap/static-role"));
  REQUIRE(ldap.deleteStaticRole(name));
  REQUIRE(httpClient.lastUrl() == url("openldap/static-role/n"));

  Vault::Kmip kmip(vaultClient);
  REQUIRE(kmip.signCsr(Vault::Path{"s"}, Vault::Path{"r"}, none));
  REQUIRE(httpClient.lastUrl() == url("kmip/scope/s/role/r/credential/sign"));
  REQUIRE(kmip.revokeCredential(Vault::Path{"s"}, Vault::Path{"r"}, none));
  REQUIRE(httpClient.lastUrl() == url("kmip/scope/s/role/r/credential/revoke"));

  Vault::Transform transform(vaultClient);
  REQUIRE(transform.createFPETransformation(name, none));
  REQUIRE(httpClient.lastUrl() == url("transform/transformations/fpe/n"));
  REQUIRE(transform.createMaskingTransformation(name, none));
  REQUIRE(httpClient.lastUrl() == url("transform/transformations/masking/n"));
  REQUIRE(transform.createTokenizationTransformation(name, none));
  REQUIRE(httpClient.lastUrl() ==
          url("transform/transformations/tokenization/n"));
  REQUIRE(transform.createTokenizationStore(name, none));
  REQUIRE(httpClient.lastUrl() == url("transform/stores/n"));
  REQUIRE(transform.createStoreSchema(name, none));
  REQUIRE(httpClient.lastUrl() == url("transform/stores/n/schema"));
  REQUIRE(transform.listStores());
  REQUIRE(httpClient.lastUrl() == url("transform/stores"));

  // The default mount lost its slash: /v1secret/delete/...
  Vault::KeyValue kv(vaultClient);
  REQUIRE(kv.del(name, {1}));
  REQUIRE(httpClient.lastUrl() == url("secret/delete/n"));
  REQUIRE(kv.destroy(name, {1}));
  REQUIRE(httpClient.lastUrl() == url("secret/destroy/n"));
  REQUIRE(kv.undelete(name, {1}));
  REQUIRE(httpClient.lastUrl() == url("secret/undelete/n"));
  REQUIRE(kv.readConfig());
  REQUIRE(httpClient.lastUrl() == url("secret/config"));

  // A mount given with slashes, as the README's example does, gave /v1//test.
  Vault::KeyValue slashed(vaultClient, Vault::SecretMount{"/test"});
  REQUIRE(slashed.read(name));
  REQUIRE(httpClient.lastUrl() == url("test/data/n"));
  REQUIRE(Vault::Pki(vaultClient, Vault::SecretMount{"/pki/"}).listRoles());
  REQUIRE(httpClient.lastUrl() == url("pki/roles"));
}

TEST_CASE("KeyValue#patch and subkeys") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  Vault::KeyValue kv(vaultClient);
  const Vault::Path name{"n"};

  REQUIRE(kv.patch(name, {{"foo", "bar"}}));
  REQUIRE(httpClient.lastMethod() == "PATCH");
  REQUIRE(httpClient.lastUrl() == url("secret/data/n"));
  REQUIRE(httpClient.lastBody() == R"({"data":{"foo":"bar"}})");

  REQUIRE(kv.patchMetadata(name, {{"max_versions", 5}}));
  REQUIRE(httpClient.lastMethod() == "PATCH");
  REQUIRE(httpClient.lastUrl() == url("secret/metadata/n"));

  REQUIRE(kv.readSubkeys(name, {{"depth", 1}}));
  REQUIRE(httpClient.lastMethod() == "GET");
  REQUIRE(httpClient.lastUrl() == url("secret/subkeys/n") + "?depth=1");

  Vault::KeyValue v1(vaultClient, Vault::KeyValue::Version::v1);
  REQUIRE_FALSE(v1.patch(name, {{"foo", "bar"}}));
}

TEST_CASE("Auth methods#endpoints use the documented methods and URLs") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Parameters none{};
  Vault::AliCloud::Auth a_AliCloud_Auth(vaultClient);
  Vault::AWS::Auth a_AWS_Auth(vaultClient);
  Vault::Azure::Auth a_Azure_Auth(vaultClient);
  Vault::GoogleCloud::Auth a_GoogleCloud_Auth(vaultClient);
  Vault::CloudFoundry a_CloudFoundry(vaultClient);
  Vault::GitHub a_GitHub(vaultClient);
  Vault::Kubernetes a_Kubernetes(vaultClient);
  Vault::Ldap a_Ldap(vaultClient);
  Vault::OCI a_OCI(vaultClient);
  Vault::Okta a_Okta(vaultClient);
  Vault::Radius a_Radius(vaultClient);
  Vault::Tls a_Tls(vaultClient);
  Vault::Tokens a_Tokens(vaultClient);
  Vault::JwtOidc a_JwtOidc(vaultClient);
  Vault::AppRole a_AppRole(vaultClient);
  Vault::Saml a_Saml(vaultClient);

  struct Call {
    std::function<std::optional<std::string>()> call;
    std::string method;
    std::string path;
  };
  const std::vector<Call> calls = {
      {[&] { return a_AliCloud_Auth.updateRole(Vault::Path{"name"}, none); },
       "POST", "auth/alicloud/role/name"},
      {[&] { return a_AWS_Auth.createRole(Vault::Path{"name"}, none); }, "POST",
       "auth/aws/role/name"},
      {[&] { return a_AWS_Auth.updateRole(Vault::Path{"name"}, none); }, "POST",
       "auth/aws/role/name"},
      {[&] { return a_AWS_Auth.configureIdentityAccessListTidy(none); }, "POST",
       "auth/aws/config/tidy/identity-accesslist"},
      {[&] { return a_AWS_Auth.readIdentityAccessListTidy(); }, "GET",
       "auth/aws/config/tidy/identity-accesslist"},
      {[&] { return a_AWS_Auth.deleteIdentityAccessListTidy(); }, "DEL",
       "auth/aws/config/tidy/identity-accesslist"},
      {[&] { return a_AWS_Auth.configureRoleTagDenyListTidy(none); }, "POST",
       "auth/aws/config/tidy/roletag-denylist"},
      {[&] { return a_AWS_Auth.readRoleTagDenyListTidy(); }, "GET",
       "auth/aws/config/tidy/roletag-denylist"},
      {[&] { return a_AWS_Auth.deleteRoleTagDenyListTidy(); }, "DEL",
       "auth/aws/config/tidy/roletag-denylist"},
      {[&] { return a_AWS_Auth.denyRoleTag(Vault::Path{"tag"}); }, "POST",
       "auth/aws/roletag-denylist/tag"},
      {[&] { return a_AWS_Auth.readRoleTagDenyList(Vault::Path{"tag"}); },
       "GET", "auth/aws/roletag-denylist/tag"},
      {[&] { return a_AWS_Auth.listRoleTagDenyList(); }, "LIST",
       "auth/aws/roletag-denylist"},
      {[&] { return a_AWS_Auth.deleteRoleTagDenyList(Vault::Path{"tag"}); },
       "DEL", "auth/aws/roletag-denylist/tag"},
      {[&] { return a_AWS_Auth.tidyRoleTagDenyList(none); }, "POST",
       "auth/aws/tidy/roletag-denylist"},
      {[&] {
         return a_AWS_Auth.readIdentityAccessList(Vault::Path{"instance"});
       },
       "GET", "auth/aws/identity-accesslist/instance"},
      {[&] { return a_AWS_Auth.listIdentityAccessList(); }, "LIST",
       "auth/aws/identity-accesslist"},
      {[&] {
         return a_AWS_Auth.deleteIdentityAccessList(Vault::Path{"instance"});
       },
       "DEL", "auth/aws/identity-accesslist/instance"},
      {[&] { return a_AWS_Auth.tidyIdentityAccessList(none); }, "POST",
       "auth/aws/tidy/identity-accesslist"},
      {[&] { return a_Azure_Auth.updateRole(Vault::Path{"name"}, none); },
       "POST", "auth/azure/role/name"},
      {[&] { return a_Azure_Auth.rotateRoot(); }, "POST",
       "auth/azure/rotate-root"},
      {[&] { return a_GoogleCloud_Auth.updateRole(Vault::Path{"name"}, none); },
       "POST", "auth/gcp/role/name"},
      {[&] { return a_GoogleCloud_Auth.rotateRoot(); }, "POST",
       "auth/gcp/config/rotate-root"},
      {[&] { return a_CloudFoundry.updateRole(Vault::Path{"name"}, none); },
       "POST", "auth/cf/roles/name"},
      {[&] { return a_GitHub.listTeamMappings(); }, "LIST",
       "auth/github/map/teams"},
      {[&] { return a_GitHub.deleteTeamMapping(Vault::Path{"team"}); }, "DEL",
       "auth/github/map/teams/team"},
      {[&] { return a_GitHub.listUserMappings(); }, "LIST",
       "auth/github/map/users"},
      {[&] { return a_GitHub.deleteUserMapping(Vault::Path{"user"}); }, "DEL",
       "auth/github/map/users/user"},
      {[&] { return a_Kubernetes.updateRole(Vault::Path{"name"}, none); },
       "POST", "auth/kubernetes/role/name"},
      {[&] { return a_Ldap.rotateRoot(); }, "POST",
       "auth/ldap/config/rotate-root"},
      {[&] { return a_OCI.deleteConfig(); }, "DEL", "auth/oci/config"},
      {[&] { return a_OCI.updateRole(Vault::Path{"name"}, none); }, "POST",
       "auth/oci/role/name"},
      {[&] { return a_Okta.updateUser(Vault::Path{"name"}, none); }, "POST",
       "auth/okta/users/name"},
      {[&] { return a_Okta.updateGroup(Vault::Path{"name"}, none); }, "POST",
       "auth/okta/groups/name"},
      {[&] { return a_Okta.verify(Vault::Path{"nonce"}); }, "GET",
       "auth/okta/verify/nonce"},
      {[&] { return a_Radius.readConfig(); }, "GET", "auth/radius/config"},
      {[&] { return a_Radius.updateUser(Vault::Path{"name"}, none); }, "POST",
       "auth/radius/users/name"},
      {[&] { return a_Tls.readConfig(); }, "GET", "auth/cert/config"},
      {[&] { return a_Tls.updateRole(Vault::Path{"name"}, none); }, "POST",
       "auth/cert/certs/name"},
      {[&] { return a_Tls.listCrls(); }, "LIST", "auth/cert/crls"},
      {[&] { return a_Tokens.revokeOAuth(none); }, "POST",
       "auth/token/revoke-oauth"},
      {[&] { return a_JwtOidc.updateRole(Vault::Path{"name"}, none); }, "POST",
       "auth/jwt/role/name"},
      {[&] { return a_JwtOidc.oidcCallback(none); }, "GET",
       "auth/jwt/oidc/callback"},
      {[&] { return a_JwtOidc.oidcFormPostCallback(none); }, "POST",
       "auth/jwt/oidc/callback"},
      {[&] { return a_AppRole.readLocalSecretIds(Vault::Path{"name"}); }, "GET",
       "auth/approle/role/name/local-secret-ids"},
      {[&] { return a_Saml.configure(none); }, "POST", "auth/saml/config"},
      {[&] { return a_Saml.readConfig(); }, "GET", "auth/saml/config"},
      {[&] { return a_Saml.createRole(Vault::Path{"name"}, none); }, "POST",
       "auth/saml/role/name"},
      {[&] { return a_Saml.updateRole(Vault::Path{"name"}, none); }, "POST",
       "auth/saml/role/name"},
      {[&] { return a_Saml.readRole(Vault::Path{"name"}); }, "GET",
       "auth/saml/role/name"},
      {[&] { return a_Saml.listRoles(); }, "LIST", "auth/saml/role"},
      {[&] { return a_Saml.deleteRole(Vault::Path{"name"}); }, "DEL",
       "auth/saml/role/name"},
      {[&] { return a_Saml.ssoServiceUrl(none); }, "POST",
       "auth/saml/sso_service_url"},
      {[&] { return a_Saml.token(none); }, "POST", "auth/saml/token"},
  };

  for (const auto &call : calls) {
    INFO(call.method << " " << call.path);
    REQUIRE(call.call());
    REQUIRE(httpClient.lastMethod() == call.method);
    REQUIRE(httpClient.lastUrl() == url(call.path));
  }
}

TEST_CASE("Auth methods#take a custom mount path") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Parameters none{};
  // Leading and trailing slashes on the mount are ignored.
  const Vault::Path mount{"/team/method/"};
  {
    Vault::AliCloud::Auth m_AliCloud_Auth(vaultClient, mount);
    REQUIRE(m_AliCloud_Auth.updateRole(Vault::Path{"name"}, none));
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/role/name"));
  }
  {
    Vault::AWS::Auth m_AWS_Auth(vaultClient, mount);
    REQUIRE(m_AWS_Auth.createRole(Vault::Path{"name"}, none));
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/role/name"));
  }
  {
    Vault::Azure::Auth m_Azure_Auth(vaultClient, mount);
    REQUIRE(m_Azure_Auth.updateRole(Vault::Path{"name"}, none));
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/role/name"));
  }
  {
    Vault::GoogleCloud::Auth m_GoogleCloud_Auth(vaultClient, mount);
    REQUIRE(m_GoogleCloud_Auth.updateRole(Vault::Path{"name"}, none));
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/role/name"));
  }
  {
    Vault::CloudFoundry m_CloudFoundry(vaultClient, mount);
    REQUIRE(m_CloudFoundry.updateRole(Vault::Path{"name"}, none));
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/roles/name"));
  }
  {
    Vault::GitHub m_GitHub(vaultClient, mount);
    REQUIRE(m_GitHub.listTeamMappings());
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/map/teams"));
  }
  {
    Vault::Kubernetes m_Kubernetes(vaultClient, mount);
    REQUIRE(m_Kubernetes.updateRole(Vault::Path{"name"}, none));
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/role/name"));
  }
  {
    Vault::Ldap m_Ldap(vaultClient, mount);
    REQUIRE(m_Ldap.rotateRoot());
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/config/rotate-root"));
  }
  {
    Vault::OCI m_OCI(vaultClient, mount);
    REQUIRE(m_OCI.deleteConfig());
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/config"));
  }
  {
    Vault::Okta m_Okta(vaultClient, mount);
    REQUIRE(m_Okta.updateUser(Vault::Path{"name"}, none));
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/users/name"));
  }
  {
    Vault::Radius m_Radius(vaultClient, mount);
    REQUIRE(m_Radius.readConfig());
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/config"));
  }
  {
    Vault::Tls m_Tls(vaultClient, mount);
    REQUIRE(m_Tls.readConfig());
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/config"));
  }
  {
    Vault::Saml m_Saml(vaultClient, mount);
    REQUIRE(m_Saml.configure(none));
    REQUIRE(httpClient.lastUrl() == url("auth/team/method/config"));
  }
}

TEST_CASE("Auth methods#requests that went to the wrong path") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Parameters none{};
  const Vault::Path role{"r"};

  Vault::AppRole appRole(vaultClient);
  // Tidying posted to role/:name/secret-id, which creates a secret ID.
  REQUIRE(appRole.tidySecretIds());
  REQUIRE(httpClient.lastMethod() == "POST");
  REQUIRE(httpClient.lastUrl() == url("auth/approle/tidy/secret-id"));
  // A property without a leading slash was joined to the role without one.
  REQUIRE(appRole.getRoleProperty(role, Vault::Path{"period"}));
  REQUIRE(httpClient.lastUrl() == url("auth/approle/role/r/period"));
  REQUIRE(appRole.updateRoleProperty(role, Vault::Path{"/period"}, none));
  REQUIRE(httpClient.lastUrl() == url("auth/approle/role/r/period"));
  REQUIRE(appRole.deleteRoleProperty(role, Vault::Path{"token-ttl"}));
  REQUIRE(httpClient.lastUrl() == url("auth/approle/role/r/token-ttl"));
  // A mount given with slashes gave /v1/auth//approle//role/.
  REQUIRE(Vault::AppRole(vaultClient, Vault::Path{"/approle/"}).list());
  REQUIRE(httpClient.lastUrl() == url("auth/approle/role/"));

  REQUIRE(Vault::Okta(vaultClient).login(Vault::Path{"u"}, none));
  REQUIRE(httpClient.lastUrl() == url("auth/okta/login/u"));

  Vault::JwtOidc oidc(vaultClient, Vault::Path{"oidc"});
  REQUIRE(oidc.oidcCallback({{"state", "s"}, {"code", "c"}}));
  REQUIRE(httpClient.lastMethod() == "GET");
  REQUIRE(httpClient.lastUrl() ==
          url("auth/oidc/oidc/callback") + "?code=c&state=s");
}

TEST_CASE("Auth strategies#log in at a custom mount") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse(R"({"auth":{"client_token":"t"}})"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };

  Vault::LdapStrategy(std::string{"u"}, std::string{"p"})
      .authenticate(vaultClient);
  REQUIRE(httpClient.lastUrl() == url("auth/ldap/login/u"));
  Vault::LdapStrategy(std::string{"u"}, std::string{"p"},
                      Vault::Path{"corp-ldap"})
      .authenticate(vaultClient);
  REQUIRE(httpClient.lastUrl() == url("auth/corp-ldap/login/u"));

  Vault::AppRoleStrategy(Vault::RoleId{"r"}, Vault::SecretId{"s"})
      .authenticate(vaultClient);
  REQUIRE(httpClient.lastUrl() == url("auth/approle/login"));
  Vault::AppRoleStrategy(Vault::RoleId{"r"}, Vault::SecretId{"s"},
                         Vault::Path{"/team/approle/"})
      .authenticate(vaultClient);
  REQUIRE(httpClient.lastUrl() == url("auth/team/approle/login"));

  Vault::JwtStrategy(Vault::RoleId{"r"}, Vault::Jwt{"j"}, Vault::Path{"oidc"})
      .authenticate(vaultClient);
  REQUIRE(httpClient.lastUrl() == url("auth/oidc/login"));
}
