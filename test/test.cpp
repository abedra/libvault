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
  MockHttpClient(Vault::Config &config,
                 Vault::ResponseErrorCallback responseErrorCallback)
      : HttpClient(
            config, [](const std::string &) {},
            std::move(responseErrorCallback)) {}

  void SetResponse(std::optional<Vault::HttpResponse> response) {
    response_ = std::move(response);
  }

  // Vault refuses writes to a path ending in a slash ("cannot write to a path
  // ending in '/'"), and a delete there reaches nothing, so no write may go
  // to one.
  static void requireWritablePath(const Vault::Url &url) {
    const std::string &value = url.value();
    const std::string path = value.substr(0, value.find('?'));
    INFO("write to " << value);
    REQUIRE_FALSE(path.back() == '/');
  }

  // Forgets the last request, so a call that sends none is noticed.
  void Reset() {
    lastMethod_.clear();
    lastUrl_.clear();
    lastBody_.clear();
  }

  [[nodiscard]] std::optional<Vault::HttpResponse>
  post(const Vault::Url &url, const Vault::Token &token,
       const Vault::Namespace &ns, const std::string &value,
       [[maybe_unused]] const Vault::CurlHeaderCallback &headerCallback)
      const override {
    return post(url, token, ns, value);
  }

  // Certificate login, which sends no token.
  [[nodiscard]] std::optional<Vault::HttpResponse>
  post(const Vault::Url &url, [[maybe_unused]] const Vault::Certificate &cert,
       [[maybe_unused]] const Vault::Certificate &key,
       [[maybe_unused]] const Vault::Namespace &ns) const override {
    lastMethod_ = "POST";
    requireWritablePath(url);
    lastBody_.clear();
    lastUrl_ = url.value();
    return response_;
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
    requireWritablePath(url);
    lastBody_ = value;
    lastUrl_ = url.value();
    tokens_.push_back(token.value());
    return response_;
  }
  [[nodiscard]] std::optional<Vault::HttpResponse>
  del(const Vault::Url &url, const Vault::Token &token,
      [[maybe_unused]] const Vault::Namespace &ns) const override {
    lastMethod_ = "DEL";
    requireWritablePath(url);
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
    requireWritablePath(url);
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
    requireWritablePath(url);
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
    requireWritablePath(url);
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
       "sys/config/ui/custom-messages"},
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

#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
// Every endpoint method the other tests do not call, checked against Vault's
// OpenAPI spec (open-source endpoints) or the API docs (Enterprise ones).
TEST_CASE("Endpoints#use the documented methods and URLs") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Parameters none{};
  Vault::AWS::Auth p0(vaultClient);
  Vault::AWS::Secrets p1(vaultClient);
  Vault::ActiveDirectory p2(vaultClient);
  Vault::AliCloud::Auth p3(vaultClient);
  Vault::AliCloud::Secrets p4(vaultClient);
  Vault::AppRole p5(vaultClient);
  Vault::Azure::Auth p6(vaultClient);
  Vault::Azure::Secrets p7(vaultClient);
  Vault::CloudFoundry p8(vaultClient);
  Vault::Consul p9(vaultClient);
  Vault::Database p10(vaultClient);
  Vault::GitHub p11(vaultClient);
  Vault::GoogleCloud::Auth p12(vaultClient);
  Vault::GoogleCloud::Secrets p13(vaultClient);
  Vault::GoogleCloudKms p14(vaultClient);
  Vault::JwtOidc p15(vaultClient);
  Vault::Kmip p16(vaultClient);
  Vault::Kubernetes p17(vaultClient);
  Vault::Ldap p18(vaultClient);
  Vault::MongoDBAtlas p19(vaultClient);
  Vault::Nomad p20(vaultClient);
  Vault::OCI p21(vaultClient);
  Vault::Okta p22(vaultClient);
  Vault::OpenLDAP p23(vaultClient);
  Vault::Pki p24(vaultClient);
  Vault::RabbitMq p25(vaultClient);
  Vault::Radius p26(vaultClient);
  Vault::SSH p27(vaultClient);
  Vault::Sys p28(vaultClient);
  Vault::Sys::Counters p29(vaultClient);
  Vault::Sys::License p30(vaultClient);
  Vault::Sys::Mfa::Duo p31(vaultClient);
  Vault::Sys::Mfa::Okta p32(vaultClient);
  Vault::Sys::Mfa::PingId p33(vaultClient);
  Vault::Sys::Mfa::Totp p34(vaultClient);
  Vault::Sys::Mounts p35(vaultClient);
  Vault::Sys::Plugins p36(vaultClient);
  Vault::Sys::UI p37(vaultClient);
  Vault::Tls p38(vaultClient);
  Vault::Transform p39(vaultClient);
  Vault::Transit p40(vaultClient);
  Vault::UserPass p41(vaultClient);
  Vault::Identity::Entity i0(vaultClient);
  Vault::Identity::Group i1(vaultClient);
  Vault::Identity::IdentityTokens i2(vaultClient);
  Vault::Identity::EntityAlias entityAlias(vaultClient);
  Vault::Identity::GroupAlias groupAlias(vaultClient);

  struct Call {
    std::function<std::optional<std::string>()> call;
    std::string method;
    std::string path;
  };
  const std::vector<Call> calls = {
      {[&] { return p0.configure(none); }, "POST", "auth/aws/config/client"},
      {[&] { return p0.readConfig(); }, "GET", "auth/aws/config/client"},
      {[&] { return p0.deleteConfig(); }, "DEL", "auth/aws/config/client"},
      {[&] { return p0.rotateRoot(); }, "POST", "auth/aws/config/rotate-root"},
      {[&] { return p0.configureIdentity(none); }, "POST",
       "auth/aws/config/identity"},
      {[&] { return p0.readIdentityConfiguration(); }, "GET",
       "auth/aws/config/identity"},
      {[&] {
         return p0.createCertificateConfiguration(Vault::Path{"path"}, none);
       },
       "POST", "auth/aws/config/certificate/path"},
      {[&] { return p0.readCertificateConfiguration(Vault::Path{"path"}); },
       "GET", "auth/aws/config/certificate/path"},
      {[&] { return p0.deleteCertificateConfiguration(Vault::Path{"path"}); },
       "DEL", "auth/aws/config/certificate/path"},
      {[&] { return p0.listCertificateConfigurations(); }, "LIST",
       "auth/aws/config/certificates"},
      {[&] { return p0.createSTSRole(Vault::Path{"path"}, none); }, "POST",
       "auth/aws/config/sts/path"},
      {[&] { return p0.readSTSRole(Vault::Path{"path"}); }, "GET",
       "auth/aws/config/sts/path"},
      {[&] { return p0.listSTSRoles(); }, "LIST", "auth/aws/config/sts"},
      {[&] { return p0.deleteSTSRole(Vault::Path{"path"}); }, "DEL",
       "auth/aws/config/sts/path"},
      {[&] { return p0.configureIdentityWhitelistTidy(none); }, "POST",
       "auth/aws/config/tidy/identity-whitelist"},
      {[&] { return p0.readIdentityWhitelistTidy(); }, "GET",
       "auth/aws/config/tidy/identity-whitelist"},
      {[&] { return p0.deleteIdentityWhitelistTidy(); }, "DEL",
       "auth/aws/config/tidy/identity-whitelist"},
      {[&] { return p0.configureRoleTagBlacklistTidy(none); }, "POST",
       "auth/aws/config/tidy/roletag-blacklist"},
      {[&] { return p0.readRoleTagBlacklistTidy(); }, "GET",
       "auth/aws/config/tidy/roletag-blacklist"},
      {[&] { return p0.deleteRoleTagBlacklistTidy(); }, "DEL",
       "auth/aws/config/tidy/roletag-blacklist"},
      {[&] { return p0.crateRole(Vault::Path{"path"}, none); }, "POST",
       "auth/aws/role/path"},
      {[&] { return p0.readRole(Vault::Path{"path"}); }, "GET",
       "auth/aws/role/path"},
      {[&] { return p0.listRoles(); }, "LIST", "auth/aws/roles"},
      {[&] { return p0.deleteRole(Vault::Path{"path"}); }, "DEL",
       "auth/aws/role/path"},
      {[&] { return p0.createRoleTags(Vault::Path{"path"}, none); }, "POST",
       "auth/aws/role/path/tag"},
      {[&] { return p0.login(none); }, "POST", "auth/aws/login"},
      {[&] { return p0.blacklistRoleTag(Vault::Path{"path"}, none); }, "POST",
       "auth/aws/roletag-blacklist/path"},
      {[&] { return p0.readRoleTagBlacklist(Vault::Path{"path"}); }, "GET",
       "auth/aws/roletag-blacklist/path"},
      {[&] { return p0.listBlacklistTags(); }, "LIST",
       "auth/aws/roletag-blacklist"},
      {[&] { return p0.deleteBlacklistTags(Vault::Path{"path"}); }, "DEL",
       "auth/aws/roletag-blacklist/path"},
      {[&] { return p0.tidyBlacklistTags(none); }, "POST",
       "auth/aws/tidy/roletag-blacklist"},
      {[&] { return p0.readIdentityWhitelist(Vault::Path{"path"}); }, "GET",
       "auth/aws/identity-whitelist/path"},
      {[&] { return p0.listIdentityWhitelist(); }, "LIST",
       "auth/aws/identity-whitelist"},
      {[&] { return p0.deleteIdentityWhitelist(Vault::Path{"path"}); }, "DEL",
       "auth/aws/identity-whitelist/path"},
      {[&] { return p0.tidyIdentityWhitelist(none); }, "POST",
       "auth/aws/tidy/identity-whitelist"},
      {[&] { return p1.configureRoot(none); }, "POST", "aws/config/root"},
      {[&] { return p1.readRoot(); }, "GET", "aws/config/root"},
      {[&] { return p1.rotateRoot(); }, "POST", "aws/config/rotate-root"},
      {[&] { return p1.configureLease(none); }, "POST", "aws/config/lease"},
      {[&] { return p1.readLease(); }, "GET", "aws/config/lease"},
      {[&] { return p1.createRole(Vault::Path{"path"}, none); }, "POST",
       "aws/roles/path"},
      {[&] { return p1.updateRole(Vault::Path{"path"}, none); }, "POST",
       "aws/roles/path"},
      {[&] { return p1.readRole(Vault::Path{"path"}); }, "GET",
       "aws/roles/path"},
      {[&] { return p1.listRoles(); }, "LIST", "aws/roles"},
      {[&] { return p1.deleteRole(Vault::Path{"path"}); }, "DEL",
       "aws/roles/path"},
      {[&] { return p1.generateCredentials(Vault::Path{"path"}); }, "GET",
       "aws/creds/path"},
      {[&] { return p1.generateStsCredentials(Vault::Path{"path"}); }, "GET",
       "aws/sts/path"},
      {[&] { return p1.generateCredentials(Vault::Path{"name"}, none); },
       "POST", "aws/creds/name"},
      {[&] { return p2.createConfig(none); }, "POST", "ad/config"},
      {[&] { return p2.readConfig(); }, "GET", "ad/config"},
      {[&] { return p2.deleteConfig(); }, "DEL", "ad/config"},
      {[&] { return p2.readRoles(); }, "LIST", "ad/roles"},
      {[&] { return p2.readRole(Vault::Path{"path"}); }, "GET",
       "ad/roles/path"},
      {[&] { return p2.createRole(Vault::Path{"path"}, none); }, "POST",
       "ad/roles/path"},
      {[&] { return p2.deleteRole(Vault::Path{"path"}); }, "DEL",
       "ad/roles/path"},
      {[&] { return p2.readCredentials(Vault::Path{"path"}); }, "GET",
       "ad/creds/path"},
      {[&] { return p2.readServiceAccounts(); }, "LIST", "ad/library"},
      {[&] { return p2.readServiceAccount(Vault::Path{"path"}); }, "GET",
       "ad/library/path"},
      {[&] { return p2.createServiceAccount(Vault::Path{"path"}, none); },
       "POST", "ad/library/path"},
      {[&] { return p2.deleteServiceAccount(Vault::Path{"path"}); }, "DEL",
       "ad/library/path"},
      {[&] { return p2.checkout(Vault::Path{"path"}, none); }, "POST",
       "ad/library/path/check-out"},
      {[&] { return p2.checkin(Vault::Path{"path"}, none); }, "POST",
       "ad/library/path/check-in"},
      {[&] { return p2.manageCheckin(Vault::Path{"path"}, none); }, "POST",
       "ad/library/manage/path/check-in"},
      {[&] { return p2.status(Vault::Path{"path"}); }, "GET",
       "ad/library/path/status"},
      {[&] { return p2.rotateRootCredentials(); }, "GET", "ad/rotate-root"},
      {[&] { return p3.createRole(Vault::Path{"path"}, none); }, "POST",
       "auth/alicloud/role/path"},
      {[&] { return p3.readRole(Vault::Path{"path"}); }, "GET",
       "auth/alicloud/role/path"},
      {[&] { return p3.listRoles(); }, "LIST", "auth/alicloud/roles"},
      {[&] { return p3.deleteRole(Vault::Path{"path"}); }, "DEL",
       "auth/alicloud/role/path"},
      {[&] { return p3.login(none); }, "POST", "auth/alicloud/login"},
      {[&] { return p4.readRole(Vault::Path{"path"}); }, "GET",
       "alicloud/role/path"},
      {[&] { return p4.createRole(Vault::Path{"path"}, none); }, "POST",
       "alicloud/role/path"},
      {[&] { return p4.deleteRole(Vault::Path{"path"}); }, "DEL",
       "alicloud/role/path"},
      {[&] { return p4.generateCredentials(Vault::Path{"path"}); }, "GET",
       "alicloud/creds/path"},
      {[&] { return p5.update(Vault::Path{"roleName"}, none); }, "POST",
       "auth/approle/role/roleName"},
      {[&] { return p5.read(Vault::Path{"roleName"}); }, "GET",
       "auth/approle/role/roleName"},
      {[&] { return p5.del(Vault::Path{"roleName"}); }, "DEL",
       "auth/approle/role/roleName"},
      {[&] { return p5.updateRoleId(Vault::Path{"roleName"}, none); }, "POST",
       "auth/approle/role/roleName/role-id"},
      {[&] { return p5.readSecretId(Vault::Path{"roleName"}, none); }, "POST",
       "auth/approle/role/roleName/secret-id/lookup"},
      {[&] { return p5.destroySecretId(Vault::Path{"roleName"}, none); },
       "POST", "auth/approle/role/roleName/secret-id/destroy"},
      {[&] { return p5.readSecretIdAccessor(Vault::Path{"roleName"}, none); },
       "POST", "auth/approle/role/roleName/secret-id-accessor/lookup"},
      {[&] {
         return p5.destroySecretIdAccessor(Vault::Path{"roleName"}, none);
       },
       "POST", "auth/approle/role/roleName/secret-id-accessor/destroy"},
      {[&] { return p5.customSecretId(Vault::Path{"roleName"}, none); }, "POST",
       "auth/approle/role/roleName/custom-secret-id"},
      {[&] { return p5.tidy(Vault::Path{"roleName"}); }, "POST",
       "auth/approle/tidy/secret-id"},
      {[&] { return p6.configure(none); }, "POST", "auth/azure/config"},
      {[&] { return p6.readConfig(); }, "GET", "auth/azure/config"},
      {[&] { return p6.deleteConfig(); }, "DEL", "auth/azure/config"},
      {[&] { return p6.createRole(Vault::Path{"path"}, none); }, "POST",
       "auth/azure/role/path"},
      {[&] { return p6.readRole(Vault::Path{"path"}); }, "GET",
       "auth/azure/role/path"},
      {[&] { return p6.listRoles(); }, "LIST", "auth/azure/role"},
      {[&] { return p6.deleteRole(Vault::Path{"path"}); }, "DEL",
       "auth/azure/role/path"},
      {[&] { return p6.login(none); }, "POST", "auth/azure/login"},
      {[&] { return p7.configure(none); }, "POST", "azure/config"},
      {[&] { return p7.readConfiguration(); }, "GET", "azure/config"},
      {[&] { return p7.deleteConfiguration(); }, "DEL", "azure/config"},
      {[&] { return p7.createRole(Vault::Path{"path"}, none); }, "POST",
       "azure/roles/path"},
      {[&] { return p7.updateRole(Vault::Path{"path"}, none); }, "POST",
       "azure/roles/path"},
      {[&] { return p7.listRoles(); }, "LIST", "azure/roles"},
      {[&] { return p7.generateCredentials(Vault::Path{"path"}); }, "GET",
       "azure/creds/path"},
      {[&] { return p8.configure(none); }, "POST", "auth/cf/config"},
      {[&] { return p8.readConfig(); }, "GET", "auth/cf/config"},
      {[&] { return p8.deleteConfig(); }, "DEL", "auth/cf/config"},
      {[&] { return p8.createRole(Vault::Path{"path"}, none); }, "POST",
       "auth/cf/roles/path"},
      {[&] { return p8.readRole(Vault::Path{"path"}); }, "GET",
       "auth/cf/roles/path"},
      {[&] { return p8.deleteRole(Vault::Path{"path"}); }, "DEL",
       "auth/cf/roles/path"},
      {[&] { return p8.listRoles(); }, "LIST", "auth/cf/roles"},
      {[&] { return p8.login(none); }, "POST", "auth/cf/login"},
      {[&] { return p9.createRole(Vault::Path{"path"}, none); }, "POST",
       "consul/roles/path"},
      {[&] { return p9.updateRole(Vault::Path{"path"}, none); }, "POST",
       "consul/roles/path"},
      {[&] { return p9.readRole(Vault::Path{"path"}); }, "GET",
       "consul/roles/path"},
      {[&] { return p9.listRoles(); }, "LIST", "consul/roles"},
      {[&] { return p9.deleteRole(Vault::Path{"path"}); }, "DEL",
       "consul/roles/path"},
      {[&] { return p9.generateCredential(Vault::Path{"path"}); }, "GET",
       "consul/creds/path"},
      {[&] { return p10.readConnection(Vault::Path{"path"}); }, "GET",
       "database/config/path"},
      {[&] { return p10.listConnections(); }, "LIST", "database/config"},
      {[&] { return p10.deleteConnection(Vault::Path{"path"}); }, "DEL",
       "database/config/path"},
      {[&] { return p10.resetConnection(Vault::Path{"path"}); }, "POST",
       "database/reset/path"},
      {[&] { return p10.rotateRootCredentials(Vault::Path{"path"}); }, "POST",
       "database/rotate-root/path"},
      {[&] { return p10.readRole(Vault::Path{"path"}); }, "GET",
       "database/roles/path"},
      {[&] { return p10.listRoles(); }, "LIST", "database/roles"},
      {[&] { return p10.createStaticRole(Vault::Path{"path"}, none); }, "POST",
       "database/static-roles/path"},
      {[&] { return p10.readStaticRole(Vault::Path{"path"}); }, "GET",
       "database/static-roles/path"},
      {[&] { return p10.listStaticRoles(); }, "LIST", "database/static-roles"},
      {[&] { return p10.deleteStaticRole(Vault::Path{"path"}); }, "DEL",
       "database/static-roles/path"},
      {[&] { return p10.getStaticCredentials(Vault::Path{"path"}); }, "GET",
       "database/static-creds/path"},
      {[&] { return p10.rotateStaticCredentials(Vault::Path{"path"}); }, "POST",
       "database/rotate-role/path"},
      {[&] { return p11.readConfig(); }, "GET", "auth/github/config"},
      {[&] { return p11.readTeamMapping(Vault::Path{"path"}); }, "GET",
       "auth/github/map/teams/path"},
      {[&] { return p11.readUserMapping(Vault::Path{"path"}); }, "GET",
       "auth/github/map/users/path"},
      {[&] { return p11.login(none); }, "POST", "auth/github/login"},
      {[&] { return p12.configure(none); }, "POST", "auth/gcp/config"},
      {[&] { return p12.readConfig(); }, "GET", "auth/gcp/config"},
      {[&] { return p12.createRole(Vault::Path{"path"}, none); }, "POST",
       "auth/gcp/role/path"},
      {[&] { return p12.editIAMServiceAccount(Vault::Path{"path"}, none); },
       "POST", "auth/gcp/role/path/service-accounts"},
      {[&] { return p12.editGCERolesLabel(Vault::Path{"path"}, none); }, "POST",
       "auth/gcp/role/path/labels"},
      {[&] { return p12.readRole(Vault::Path{"path"}); }, "GET",
       "auth/gcp/role/path"},
      {[&] { return p12.listRoles(); }, "LIST", "auth/gcp/roles"},
      {[&] { return p12.deleteRole(Vault::Path{"path"}); }, "DEL",
       "auth/gcp/role/path"},
      {[&] { return p12.login(none); }, "POST", "auth/gcp/login"},
      {[&] { return p13.configure(none); }, "POST", "gcp/config"},
      {[&] { return p13.rotateRoot(); }, "POST", "gcp/config/rotate-root"},
      {[&] { return p13.readConfig(); }, "GET", "gcp/config"},
      {[&] { return p13.createRoleset(Vault::Path{"path"}, none); }, "POST",
       "gcp/roleset/path"},
      {[&] { return p13.updateRoleset(Vault::Path{"path"}, none); }, "POST",
       "gcp/roleset/path"},
      {[&] { return p13.rotateRolesetAccount(Vault::Path{"path"}); }, "POST",
       "gcp/roleset/path/rotate"},
      {[&] { return p13.rotateRolesetAccountKey(Vault::Path{"path"}); }, "POST",
       "gcp/roleset/path/rotate-key"},
      {[&] { return p13.readRoleset(Vault::Path{"path"}); }, "GET",
       "gcp/roleset/path"},
      {[&] { return p13.listRolesets(); }, "LIST", "gcp/rolesets"},
      {[&] { return p13.deleteRoleset(Vault::Path{"path"}); }, "DEL",
       "gcp/roleset/path"},
      {[&] { return p13.generateSecretToken(Vault::Path{"path"}); }, "GET",
       "gcp/token/path"},
      {[&] { return p13.generateSecretKey(Vault::Path{"path"}); }, "GET",
       "gcp/key/path"},
      {[&] { return p14.configure(none); }, "POST", "gcpkms/config"},
      {[&] { return p14.readConfiguration(); }, "GET", "gcpkms/config"},
      {[&] { return p14.deleteConfiguration(); }, "DEL", "gcpkms/config"},
      {[&] { return p14.decrypt(Vault::Path{"path"}, none); }, "POST",
       "gcpkms/decrypt/path"},
      {[&] { return p14.encrypt(Vault::Path{"path"}, none); }, "POST",
       "gcpkms/encrypt/path"},
      {[&] { return p14.reencrypt(Vault::Path{"path"}, none); }, "POST",
       "gcpkms/reencrypt/path"},
      {[&] { return p14.sign(Vault::Path{"path"}, none); }, "POST",
       "gcpkms/sign/path"},
      {[&] { return p14.verify(Vault::Path{"path"}, none); }, "POST",
       "gcpkms/verify/path"},
      {[&] { return p14.listKeys(); }, "LIST", "gcpkms/keys"},
      {[&] { return p14.createKey(Vault::Path{"path"}, none); }, "POST",
       "gcpkms/keys/path"},
      {[&] { return p14.updateKey(Vault::Path{"path"}, none); }, "POST",
       "gcpkms/keys/path"},
      {[&] { return p14.deleteKey(Vault::Path{"path"}); }, "DEL",
       "gcpkms/keys/path"},
      {[&] { return p14.readKey(Vault::Path{"path"}); }, "GET",
       "gcpkms/keys/path"},
      {[&] { return p14.readKeyConfiguration(Vault::Path{"path"}); }, "GET",
       "gcpkms/keys/config/path"},
      {[&] { return p14.updateKeyConfiguration(Vault::Path{"path"}, none); },
       "POST", "gcpkms/keys/config/path"},
      {[&] { return p14.deregisterKey(Vault::Path{"path"}); }, "POST",
       "gcpkms/keys/deregister/path"},
      {[&] { return p14.registerKey(Vault::Path{"path"}, none); }, "POST",
       "gcpkms/keys/register/path"},
      {[&] { return p14.rotateKey(Vault::Path{"path"}); }, "POST",
       "gcpkms/keys/rotate/path"},
      {[&] { return p14.trimKeyVersions(Vault::Path{"path"}); }, "POST",
       "gcpkms/keys/trim/path"},
      {[&] { return p15.configure(none); }, "POST", "auth/jwt/config"},
      {[&] { return p15.readConfig(); }, "GET", "auth/jwt/config"},
      {[&] { return p15.createRole(Vault::Path{"path"}, none); }, "POST",
       "auth/jwt/role/path"},
      {[&] { return p15.readRole(Vault::Path{"path"}); }, "GET",
       "auth/jwt/role/path"},
      {[&] { return p15.listRoles(); }, "LIST", "auth/jwt/role"},
      {[&] { return p15.deleteRole(Vault::Path{"path"}); }, "DEL",
       "auth/jwt/role/path"},
      {[&] { return p15.oidcAuthorizationUrlRequest(none); }, "POST",
       "auth/jwt/oidc/auth_url"},
      {[&] { return p15.oidcCallback(); }, "GET", "auth/jwt/oidc/callback"},
      {[&] { return p15.jwtLogin(none); }, "POST", "auth/jwt/login"},
      {[&] { return p15.oidcCallback(none); }, "GET", "auth/jwt/oidc/callback"},
      {[&] { return p16.configure(none); }, "POST", "kmip/config"},
      {[&] { return p16.readConfig(); }, "GET", "kmip/config"},
      {[&] { return p16.readCa(); }, "GET", "kmip/ca"},
      {[&] { return p16.writeScope(Vault::Path{"path"}, none); }, "POST",
       "kmip/scope/path"},
      {[&] { return p16.listScopes(); }, "LIST", "kmip/scope"},
      {[&] { return p16.deleteScope(Vault::Path{"path"}); }, "DEL",
       "kmip/scope/path"},
      {[&] {
         return p16.writeRole(Vault::Path{"scope"}, Vault::Path{"role"}, none);
       },
       "POST", "kmip/scope/scope/role/role"},
      {[&] { return p16.readRole(Vault::Path{"scope"}, Vault::Path{"role"}); },
       "GET", "kmip/scope/scope/role/role"},
      {[&] { return p16.listRoles(Vault::Path{"path"}); }, "LIST",
       "kmip/scope/path/role"},
      {[&] {
         return p16.deleteRole(Vault::Path{"scope"}, Vault::Path{"role"});
       },
       "DEL", "kmip/scope/scope/role/role"},
      {[&] {
         return p16.generateCredential(Vault::Path{"scope"},
                                       Vault::Path{"role"}, none);
       },
       "POST", "kmip/scope/scope/role/role/credential/generate"},
      {[&] {
         return p16.lookupCredential(Vault::Path{"scope"}, Vault::Path{"role"});
       },
       "GET", "kmip/scope/scope/role/role/credential/lookup"},
      {[&] {
         return p16.listCredentialSerialNumbers(Vault::Path{"scope"},
                                                Vault::Path{"role"});
       },
       "LIST", "kmip/scope/scope/role/role/credential"},
      {[&] {
         return p16.lookupCredential(Vault::Path{"scope"}, Vault::Path{"role"},
                                     none);
       },
       "GET", "kmip/scope/scope/role/role/credential/lookup"},
      {[&] { return p16.deleteScope(Vault::Path{"scope"}, none); }, "DEL",
       "kmip/scope/scope"},
      {[&] { return p16.readCa(Vault::Path{"name"}); }, "GET", "kmip/ca/name"},
      {[&] { return p17.configure(none); }, "POST", "auth/kubernetes/config"},
      {[&] { return p17.readConfig(); }, "GET", "auth/kubernetes/config"},
      {[&] { return p17.createRole(Vault::Path{"path"}, none); }, "POST",
       "auth/kubernetes/role/path"},
      {[&] { return p17.readRole(Vault::Path{"path"}); }, "GET",
       "auth/kubernetes/role/path"},
      {[&] { return p17.listRoles(); }, "LIST", "auth/kubernetes/role"},
      {[&] { return p17.deleteRole(Vault::Path{"path"}); }, "DEL",
       "auth/kubernetes/role/path"},
      {[&] { return p17.login(none); }, "POST", "auth/kubernetes/login"},
      {[&] { return p18.configure(none); }, "POST", "auth/ldap/config"},
      {[&] { return p18.listGroups(); }, "LIST", "auth/ldap/groups"},
      {[&] { return p18.readGroup(Vault::Path{"path"}); }, "GET",
       "auth/ldap/groups/path"},
      {[&] { return p18.createGroup(Vault::Path{"path"}, none); }, "POST",
       "auth/ldap/groups/path"},
      {[&] { return p18.updateGroup(Vault::Path{"path"}, none); }, "POST",
       "auth/ldap/groups/path"},
      {[&] { return p18.deleteGroup(Vault::Path{"path"}); }, "DEL",
       "auth/ldap/groups/path"},
      {[&] { return p18.listUsers(); }, "LIST", "auth/ldap/users"},
      {[&] { return p18.readUser(Vault::Path{"path"}); }, "GET",
       "auth/ldap/users/path"},
      {[&] { return p18.createUser(Vault::Path{"path"}, none); }, "POST",
       "auth/ldap/users/path"},
      {[&] { return p18.updateUser(Vault::Path{"path"}, none); }, "POST",
       "auth/ldap/users/path"},
      {[&] { return p18.deleteUser(Vault::Path{"path"}); }, "DEL",
       "auth/ldap/users/path"},
      {[&] { return p18.login(Vault::Path{"path"}, none); }, "POST",
       "auth/ldap/login/path"},
      {[&] { return p19.configure(none); }, "POST", "mongodbatlas/config"},
      {[&] { return p19.createRole(Vault::Path{"path"}, none); }, "POST",
       "mongodbatlas/roles/path"},
      {[&] { return p19.updateRole(Vault::Path{"path"}, none); }, "POST",
       "mongodbatlas/roles/path"},
      {[&] { return p19.readRole(Vault::Path{"path"}); }, "GET",
       "mongodbatlas/roles/path"},
      {[&] { return p19.listRoles(); }, "LIST", "mongodbatlas/roles"},
      {[&] { return p19.deleteRole(Vault::Path{"path"}); }, "DEL",
       "mongodbatlas/roles/path"},
      {[&] { return p19.readCredential(Vault::Path{"path"}); }, "GET",
       "mongodbatlas/creds/path"},
      {[&] { return p20.readAccessConfiguration(); }, "GET",
       "nomad/config/access"},
      {[&] { return p20.deleteLeaseConfiguration(); }, "DEL",
       "nomad/config/lease"},
      {[&] { return p20.createRole(Vault::Path{"path"}, none); }, "POST",
       "nomad/role/path"},
      {[&] { return p20.updateRole(Vault::Path{"path"}, none); }, "POST",
       "nomad/role/path"},
      {[&] { return p20.readRole(Vault::Path{"path"}); }, "GET",
       "nomad/role/path"},
      {[&] { return p20.listRoles(); }, "LIST", "nomad/role"},
      {[&] { return p20.deleteRole(Vault::Path{"path"}); }, "DEL",
       "nomad/role/path"},
      {[&] { return p20.generateCredential(Vault::Path{"path"}); }, "GET",
       "nomad/creds/path"},
      {[&] { return p21.createRole(Vault::Path{"path"}, none); }, "POST",
       "auth/oci/role/path"},
      {[&] { return p21.readRole(Vault::Path{"path"}); }, "GET",
       "auth/oci/role/path"},
      {[&] { return p21.listRoles(); }, "LIST", "auth/oci/role"},
      {[&] { return p21.deleteRole(Vault::Path{"path"}); }, "DEL",
       "auth/oci/role/path"},
      {[&] { return p21.login(Vault::Path{"path"}, none); }, "POST",
       "auth/oci/login/path"},
      {[&] { return p22.readConfig(); }, "GET", "auth/okta/config"},
      {[&] { return p22.listUsers(); }, "LIST", "auth/okta/users"},
      {[&] { return p22.readUser(Vault::Path{"path"}); }, "GET",
       "auth/okta/users/path"},
      {[&] { return p22.deleteUser(Vault::Path{"path"}); }, "DEL",
       "auth/okta/users/path"},
      {[&] { return p22.listGroups(); }, "LIST", "auth/okta/groups"},
      {[&] { return p22.readGroup(Vault::Path{"path"}); }, "GET",
       "auth/okta/groups/path"},
      {[&] { return p22.deleteGroup(Vault::Path{"path"}); }, "DEL",
       "auth/okta/groups/path"},
      {[&] { return p23.configure(none); }, "POST", "openldap/config"},
      {[&] { return p23.readConfiguration(); }, "GET", "openldap/config"},
      {[&] { return p23.deleteConfiguration(); }, "DEL", "openldap/config"},
      {[&] { return p23.readStaticRole(Vault::Path{"path"}); }, "GET",
       "openldap/static-role/path"},
      {[&] { return p23.createStaticRole(Vault::Path{"path"}, none); }, "POST",
       "openldap/static-role/path"},
      {[&] { return p23.getStaticRolePassword(Vault::Path{"path"}); }, "GET",
       "openldap/static-cred/path"},
      {[&] { return p23.rotateStaticRolePassword(Vault::Path{"path"}); },
       "POST", "openldap/rotate-role/path"},
      {[&] { return p23.rotateRootPassword(); }, "POST",
       "openldap/rotate-root"},
      {[&] { return p24.readCACertificate(); }, "GET", "pki/ca/pem"},
      {[&] { return p24.readCACertificateChain(); }, "GET", "pki/ca_chain"},
      {[&] { return p24.deleteRoot(); }, "DEL", "pki/root"},
      {[&] { return p24.updateRole(Vault::Path{"path"}, none); }, "POST",
       "pki/roles/path"},
      {[&] { return p24.deleteRole(Vault::Path{"path"}); }, "DEL",
       "pki/roles/path"},
      {[&] { return p24.configureCA(none); }, "POST", "pki/config/ca"},
      {[&] { return p24.readURLs(); }, "GET", "pki/config/urls"},
      {[&] { return p24.readCRL(); }, "GET", "pki/crl/pem"},
      {[&] {
         return p24.generateIntermediate(Vault::KeyType{"keyType"}, none);
       },
       "POST", "pki/intermediate/generate/keyType"},
      {[&] { return p24.signIntermediate(none); }, "POST",
       "pki/root/sign-intermediate"},
      {[&] { return p24.setSignedIntermediate(none); }, "POST",
       "pki/intermediate/set-signed"},
      {[&] { return p24.signSelfIssued(none); }, "POST",
       "pki/root/sign-self-issued"},
      {[&] { return p24.sign(Vault::Path{"path"}, none); }, "POST",
       "pki/sign/path"},
      {[&] { return p24.signVerbatim(Vault::Path{"path"}, none); }, "POST",
       "pki/sign-verbatim/path"},
      {[&] { return p24.generateCertificate(Vault::Path{"path"}, none); },
       "POST", "pki/issue/path"},
      {[&] { return p24.tidy(none); }, "POST", "pki/tidy"},
      {[&] { return p24.listRevoked(); }, "LIST", "pki/certs/revoked"},
      {[&] { return p24.signVerbatim(none); }, "POST", "pki/sign-verbatim"},
      {[&] { return p25.readRole(Vault::Path{"path"}); }, "GET",
       "rabbitmq/roles/path"},
      {[&] { return p26.readUser(Vault::Path{"path"}); }, "GET",
       "auth/radius/users/path"},
      {[&] { return p26.deleteUser(Vault::Path{"path"}); }, "DEL",
       "auth/radius/users/path"},
      {[&] { return p26.listUsers(); }, "LIST", "auth/radius/users"},
      {[&] { return p26.login(none); }, "POST", "auth/radius/login"},
      {[&] { return p27.createKey(Vault::Path{"path"}, none); }, "POST",
       "ssh/keys/path"},
      {[&] { return p27.updateKey(Vault::Path{"path"}, none); }, "POST",
       "ssh/keys/path"},
      {[&] { return p27.deleteKey(Vault::Path{"path"}); }, "DEL",
       "ssh/keys/path"},
      {[&] { return p27.listRoles(); }, "LIST", "ssh/roles"},
      {[&] { return p27.listZeroAddressRoles(); }, "GET",
       "ssh/config/zeroaddress"},
      {[&] { return p27.configureZeroAddressRoles(none); }, "POST",
       "ssh/config/zeroaddress"},
      {[&] { return p27.deleteZeroAddressRole(); }, "DEL",
       "ssh/config/zeroaddress"},
      {[&] { return p27.generateCredentials(Vault::Path{"path"}, none); },
       "POST", "ssh/creds/path"},
      {[&] { return p27.listRolesByIp(none); }, "POST", "ssh/lookup"},
      {[&] { return p27.verifyOtp(none); }, "POST", "ssh/verify"},
      {[&] { return p27.deleteCA(); }, "DEL", "ssh/config/ca"},
      {[&] { return p27.signKey(Vault::Path{"path"}, none); }, "POST",
       "ssh/sign/path"},
      {[&] { return p28.auditHash(Vault::Path{"path"}, none); }, "POST",
       "sys/audit-hash/path"},
      {[&] { return p28.capabilities(none); }, "POST", "sys/capabilities"},
      {[&] { return p28.capabilitiesAccessor(none); }, "POST",
       "sys/capabilities-accessor"},
      {[&] { return p28.capabilitiesSelf(none); }, "POST",
       "sys/capabilities-self"},
      {[&] { return p28.state(); }, "GET", "sys/config/state/sanitized"},
      {[&] { return p28.hostInfo(); }, "GET", "sys/host-info"},
      {[&] { return p28.keyStatus(); }, "GET", "sys/key-status"},
      {[&] { return p28.metrics(); }, "GET", "sys/metrics"},
      {[&] { return p28.reloadPlugin(none); }, "PUT",
       "sys/plugins/reload/backend"},
      {[&] { return p28.remount(none); }, "POST", "sys/remount"},
      {[&] { return p28.rotate(); }, "PUT", "sys/rotate"},
      {[&] { return p28.seal(); }, "PUT", "sys/seal"},
      {[&] { return p28.sealStatus(); }, "GET", "sys/seal-status"},
      {[&] { return p28.stepDown(); }, "PUT", "sys/step-down"},
      {[&] { return p28.unseal(none); }, "POST", "sys/unseal"},
      {[&] { return p28.openApi(); }, "GET", "sys/internal/specs/openapi"},
      {[&] {
         return p28.reloadPlugin(Vault::Path{"type"}, Vault::Path{"name"},
                                 none);
       },
       "POST", "sys/plugins/reload/type/name"},
      {[&] { return p29.requests(); }, "GET", "sys/internal/counters/requests"},
      {[&] { return p29.entities(); }, "GET", "sys/internal/counters/entities"},
      {[&] { return p29.tokens(); }, "GET", "sys/internal/counters/tokens"},
      {[&] { return p30.read(); }, "GET", "sys/license"},
      {[&] { return p30.install(none); }, "PUT", "sys/license"},
      {[&] { return p31.configure(Vault::Path{"path"}, none); }, "POST",
       "sys/mfa/method/duo/path"},
      {[&] { return p32.configure(Vault::Path{"path"}, none); }, "POST",
       "sys/mfa/method/okta/path"},
      {[&] { return p32.del(Vault::Path{"path"}); }, "DEL",
       "sys/mfa/method/okta/path"},
      {[&] { return p32.del(Vault::Path{"path"}, none); }, "DEL",
       "sys/mfa/method/okta/path"},
      {[&] { return p33.configure(Vault::Path{"path"}, none); }, "POST",
       "sys/mfa/method/pingid/path"},
      {[&] { return p33.del(Vault::Path{"path"}); }, "DEL",
       "sys/mfa/method/pingid/path"},
      {[&] { return p33.del(Vault::Path{"path"}, none); }, "DEL",
       "sys/mfa/method/pingid/path"},
      {[&] { return p34.configure(Vault::Path{"path"}, none); }, "POST",
       "sys/mfa/method/totp/path"},
      {[&] { return p34.del(Vault::Path{"path"}); }, "DEL",
       "sys/mfa/method/totp/path"},
      {[&] { return p34.del(Vault::Path{"path"}, none); }, "DEL",
       "sys/mfa/method/totp/path"},
      {[&] { return p34.generate(Vault::Path{"path"}); }, "GET",
       "sys/mfa/method/totp/path/generate"},
      {[&] { return p34.adminGenerate(Vault::Path{"path"}, none); }, "POST",
       "sys/mfa/method/totp/path/admin-generate"},
      {[&] { return p34.adminDestroy(Vault::Path{"path"}, none); }, "POST",
       "sys/mfa/method/totp/path/admin-destroy"},
      {[&] { return p35.list(); }, "GET", "sys/mounts"},
      {[&] { return p35.readUi(); }, "GET", "sys/internal/ui/mounts"},
      {[&] { return p35.read(); }, "GET", "sys/mounts"},
      {[&] { return p35.readConfiguration(Vault::SecretMount{"path"}); }, "GET",
       "sys/mounts/path/tune"},
      {[&] { return p35.tuneConfiguration(Vault::SecretMount{"path"}, none); },
       "POST", "sys/mounts/path/tune"},
      {[&] { return p36.list(); }, "GET", "sys/plugins/catalog/"},
      {[&] { return p36.list(Vault::Path{"path"}); }, "LIST",
       "sys/plugins/catalog/path"},
      {[&] { return p36.reg(Vault::Path{"type"}, Vault::Path{"name"}, none); },
       "PUT", "sys/plugins/catalog/type/name"},
      {[&] { return p36.read(Vault::Path{"type"}, Vault::Path{"name"}); },
       "GET", "sys/plugins/catalog/type/name"},
      {[&] { return p36.read(Vault::Path{"type"}, Vault::Path{"name"}, none); },
       "GET", "sys/plugins/catalog/type/name"},
      {[&] { return p36.del(Vault::Path{"type"}, Vault::Path{"name"}); }, "DEL",
       "sys/plugins/catalog/type/name"},
      {[&] { return p36.del(Vault::Path{"type"}, Vault::Path{"name"}, none); },
       "DEL", "sys/plugins/catalog/type/name"},
      {[&] { return p37.list(); }, "LIST", "sys/config/ui/headers/"},
      {[&] { return p37.read(Vault::Path{"path"}); }, "GET",
       "sys/config/ui/headers/path"},
      {[&] { return p37.read(Vault::Path{"path"}, none); }, "GET",
       "sys/config/ui/headers/path"},
      {[&] { return p38.createRole(Vault::Path{"path"}, none); }, "POST",
       "auth/cert/certs/path"},
      {[&] { return p38.readRole(Vault::Path{"path"}); }, "GET",
       "auth/cert/certs/path"},
      {[&] { return p38.listRoles(); }, "LIST", "auth/cert/certs"},
      {[&] { return p38.deleteRole(Vault::Path{"path"}); }, "DEL",
       "auth/cert/certs/path"},
      {[&] { return p38.createCrl(Vault::Path{"path"}, none); }, "POST",
       "auth/cert/crls/path"},
      {[&] { return p38.readCrl(Vault::Path{"path"}); }, "GET",
       "auth/cert/crls/path"},
      {[&] { return p38.deleteCrl(Vault::Path{"path"}); }, "DEL",
       "auth/cert/crls/path"},
      {[&] { return p38.login(none); }, "POST", "auth/cert/login"},
      {[&] { return p39.createRole(Vault::Path{"path"}, none); }, "POST",
       "transform/role/path"},
      {[&] { return p39.updateRole(Vault::Path{"path"}, none); }, "POST",
       "transform/role/path"},
      {[&] { return p39.readRole(Vault::Path{"path"}); }, "GET",
       "transform/role/path"},
      {[&] { return p39.listRoles(); }, "LIST", "transform/role"},
      {[&] { return p39.deleteRole(Vault::Path{"path"}); }, "DEL",
       "transform/role/path"},
      {[&] { return p39.createTransformation(Vault::Path{"path"}, none); },
       "POST", "transform/transformation/path"},
      {[&] { return p39.updateTransformation(Vault::Path{"path"}, none); },
       "POST", "transform/transformation/path"},
      {[&] { return p39.updateFPETransformation(Vault::Path{"path"}, none); },
       "POST", "transform/transformations/fpe/path"},
      {[&] {
         return p39.updateMaskingTransformation(Vault::Path{"path"}, none);
       },
       "POST", "transform/transformations/masking/path"},
      {[&] {
         return p39.updateTokenizationTransformation(Vault::Path{"path"}, none);
       },
       "POST", "transform/transformations/tokenization/path"},
      {[&] { return p39.readTransformation(Vault::Path{"path"}); }, "GET",
       "transform/transformation/path"},
      {[&] { return p39.listTransformations(); }, "LIST",
       "transform/transformation"},
      {[&] { return p39.deleteTransformation(Vault::Path{"path"}); }, "DEL",
       "transform/transformation/path"},
      {[&] { return p39.createTemplate(Vault::Path{"path"}, none); }, "POST",
       "transform/template/path"},
      {[&] { return p39.updateTemplate(Vault::Path{"path"}, none); }, "POST",
       "transform/template/path"},
      {[&] { return p39.readTemplate(Vault::Path{"path"}); }, "GET",
       "transform/template/path"},
      {[&] { return p39.listTemplates(); }, "LIST", "transform/template"},
      {[&] { return p39.deleteTemplate(Vault::Path{"path"}); }, "DEL",
       "transform/template/path"},
      {[&] { return p39.createAlphabet(Vault::Path{"path"}, none); }, "POST",
       "transform/alphabet/path"},
      {[&] { return p39.updateAlphabet(Vault::Path{"path"}, none); }, "POST",
       "transform/alphabet/path"},
      {[&] { return p39.readAlphabet(Vault::Path{"path"}); }, "GET",
       "transform/alphabet/path"},
      {[&] { return p39.listAlphabets(); }, "LIST", "transform/alphabet"},
      {[&] { return p39.deleteAlphabet(Vault::Path{"path"}); }, "DEL",
       "transform/alphabet/path"},
      {[&] { return p39.updateTokenizationStore(Vault::Path{"path"}, none); },
       "POST", "transform/stores/path"},
      {[&] { return p39.updateStoreSchema(Vault::Path{"path"}, none); }, "POST",
       "transform/stores/path/schema"},
      {[&] { return p39.readStore(Vault::Path{"path"}); }, "GET",
       "transform/stores/path"},
      {[&] { return p39.deleteStore(Vault::Path{"path"}); }, "DEL",
       "transform/stores/path"},
      {[&] { return p39.encode(Vault::Path{"path"}, none); }, "POST",
       "transform/encode/path"},
      {[&] { return p39.decode(Vault::Path{"path"}, none); }, "POST",
       "transform/decode/path"},
      {[&] { return p39.validateToken(Vault::Path{"path"}, none); }, "POST",
       "transform/validate/path"},
      {[&] { return p39.checkTokenization(Vault::Path{"path"}, none); }, "POST",
       "transform/tokenized/path"},
      {[&] { return p39.retrieveTokenMetadata(Vault::Path{"path"}, none); },
       "POST", "transform/metadata/path"},
      {[&] {
         return p39.decode(Vault::Path{"role"}, Vault::Path{"format"}, none);
       },
       "POST", "transform/decode/role/format"},
      {[&] { return p40.listKeys(); }, "LIST", "transit/keys"},
      {[&] { return p40.rotateKey(Vault::Path{"path"}); }, "POST",
       "transit/keys/path/rotate"},
      {[&] {
         return p40.exportKey(Vault::KeyType{"keyType"}, Vault::Path{"path"},
                              Vault::Path{"version"});
       },
       "GET", "transit/export/keyType/path/version"},
      {[&] { return p40.rewrap(Vault::Path{"path"}, none); }, "POST",
       "transit/rewrap/path"},
      {[&] {
         return p40.verify(Vault::Path{"key"}, Vault::Algorithm{"algorithm"},
                           none);
       },
       "POST", "transit/verify/key/algorithm"},
      {[&] { return p40.verify(Vault::Path{"key"}, none); }, "POST",
       "transit/verify/key"},
      {[&] { return p40.restore(Vault::Path{"path"}, none); }, "POST",
       "transit/restore/path"},
      {[&] { return p40.trim(Vault::Path{"path"}, none); }, "POST",
       "transit/keys/path/trim"},
      {[&] { return p40.configureCache(none); }, "POST",
       "transit/cache-config"},
      {[&] { return p40.readCacheConfiguration(); }, "GET",
       "transit/cache-config"},
      {[&] { return p40.rotateKey(Vault::Path{"name"}, none); }, "POST",
       "transit/keys/name/rotate"},
      {[&] { return p40.restore(none); }, "POST", "transit/restore"},
      {[&] { return p41.updateUser(Vault::Path{"path"}, none); }, "POST",
       "auth/userpass/users/path"},
      {[&] { return p41.readUser(Vault::Path{"path"}); }, "GET",
       "auth/userpass/users/path"},
      {[&] { return p41.updatePassword(Vault::Path{"path"}, none); }, "POST",
       "auth/userpass/users/path/password"},
      {[&] { return p41.updatePolicy(Vault::Path{"path"}, none); }, "POST",
       "auth/userpass/users/path/policies"},
      {[&] { return i0.create(none); }, "POST", "identity/entity"},
      {[&] { return i0.readById(Vault::Path{"path"}); }, "GET",
       "identity/entity/id/path"},
      {[&] { return i0.updateById(Vault::Path{"path"}, none); }, "POST",
       "identity/entity/id/path"},
      {[&] { return i0.deleteById(Vault::Path{"path"}); }, "DEL",
       "identity/entity/id/path"},
      {[&] { return i0.batchDeleteById(none); }, "POST",
       "identity/entity/batch-delete"},
      {[&] { return i0.listById(); }, "LIST", "identity/entity/id"},
      {[&] { return i0.createByName(Vault::Path{"path"}, none); }, "POST",
       "identity/entity/name/path"},
      {[&] { return i0.updateByName(Vault::Path{"path"}, none); }, "POST",
       "identity/entity/name/path"},
      {[&] { return i0.readByName(Vault::Path{"path"}); }, "GET",
       "identity/entity/name/path"},
      {[&] { return i0.deleteByName(Vault::Path{"path"}); }, "DEL",
       "identity/entity/name/path"},
      {[&] { return i0.merge(none); }, "POST", "identity/entity/merge"},
      {[&] { return i1.create(none); }, "POST", "identity/group"},
      {[&] { return i1.readById(Vault::Path{"path"}); }, "GET",
       "identity/group/id/path"},
      {[&] { return i1.updateById(Vault::Path{"path"}, none); }, "POST",
       "identity/group/id/path"},
      {[&] { return i1.deleteById(Vault::Path{"path"}); }, "DEL",
       "identity/group/id/path"},
      {[&] { return i1.listById(); }, "LIST", "identity/group/id"},
      {[&] { return i1.createByName(Vault::Path{"path"}, none); }, "POST",
       "identity/group/name/path"},
      {[&] { return i1.updateByName(Vault::Path{"path"}, none); }, "POST",
       "identity/group/name/path"},
      {[&] { return i1.readByName(Vault::Path{"path"}); }, "GET",
       "identity/group/name/path"},
      {[&] { return i1.deleteByName(Vault::Path{"path"}); }, "DEL",
       "identity/group/name/path"},
      {[&] { return i2.configure(none); }, "POST", "identity/oidc/config"},
      {[&] { return i2.readConfigurations(); }, "GET", "identity/oidc/config"},
      {[&] { return i2.createNamedKey(Vault::Path{"path"}, none); }, "POST",
       "identity/oidc/key/path"},
      {[&] { return i2.readNamedKey(Vault::Path{"path"}); }, "GET",
       "identity/oidc/key/path"},
      {[&] { return i2.deleteNamedKey(Vault::Path{"path"}); }, "DEL",
       "identity/oidc/key/path"},
      {[&] { return i2.rotateNamedKey(Vault::Path{"path"}, none); }, "POST",
       "identity/oidc/key/path/rotate"},
      {[&] { return i2.createRole(Vault::Path{"path"}, none); }, "POST",
       "identity/oidc/role/path"},
      {[&] { return i2.updateRole(Vault::Path{"path"}, none); }, "POST",
       "identity/oidc/role/path"},
      {[&] { return i2.readRole(Vault::Path{"path"}); }, "GET",
       "identity/oidc/role/path"},
      {[&] { return i2.deleteRole(Vault::Path{"path"}); }, "DEL",
       "identity/oidc/role/path"},
      {[&] { return i2.listRoles(); }, "LIST", "identity/oidc/role"},
      {[&] { return i2.generateSignedIdToken(Vault::Path{"path"}); }, "GET",
       "identity/oidc/token/path"},
      {[&] { return i2.readWellKnownConfigurations(); }, "GET",
       "identity/oidc/.well-known/openid-configuration"},
      {[&] { return i2.readActivePublicKeys(); }, "GET",
       "identity/oidc/.well-known/keys"},
      {[&] { return entityAlias.readById(Vault::Path{"i"}); }, "GET",
       "identity/entity-alias/id/i"},
      {[&] { return entityAlias.updateById(Vault::Path{"i"}, none); }, "POST",
       "identity/entity-alias/id/i"},
      {[&] { return entityAlias.deleteById(Vault::Path{"i"}); }, "DEL",
       "identity/entity-alias/id/i"},
      {[&] { return entityAlias.listById(); }, "LIST",
       "identity/entity-alias/id"},
      {[&] { return entityAlias.create(none); }, "POST",
       "identity/entity-alias"},
      {[&] { return groupAlias.readById(Vault::Path{"i"}); }, "GET",
       "identity/group-alias/id/i"},
      {[&] { return groupAlias.updateById(Vault::Path{"i"}, none); }, "POST",
       "identity/group-alias/id/i"},
      {[&] { return groupAlias.deleteById(Vault::Path{"i"}); }, "DEL",
       "identity/group-alias/id/i"},
      {[&] { return groupAlias.listById(); }, "LIST",
       "identity/group-alias/id"},
      {[&] { return groupAlias.create(none); }, "POST", "identity/group-alias"},
  };

  for (const auto &call : calls) {
    INFO(call.method << " " << call.path);
    httpClient.Reset();
    REQUIRE(call.call());
    REQUIRE(httpClient.lastMethod() == call.method);
    REQUIRE(httpClient.lastUrl() == url(call.path));
  }
}
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

// The classes that predate the endpoint tables above.
TEST_CASE("Endpoints#older classes use the documented methods and URLs") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Parameters none{};
  Vault::Kerberos kerberos(vaultClient);
  Vault::Identity::Lookup lookup(vaultClient);
  Vault::Sys::Audit audit(vaultClient);
  Vault::Sys::Auditing auditing(vaultClient);
  Vault::Sys::ControlGroup controlGroup(vaultClient);
  Vault::Sys::GenerateRoot generateRoot(vaultClient);
  Vault::Sys::Init init(vaultClient);
  Vault::Sys::Leases leases(vaultClient);
  Vault::Sys::Namespaces namespaces(vaultClient);
  Vault::Sys::Policies::ACL acl(vaultClient);
  Vault::Sys::Policies::RGP rgp(vaultClient);
  Vault::Sys::Policies::EGP egp(vaultClient);
  Vault::Sys::Policy policy(vaultClient);
  Vault::Sys::Pprof pprof(vaultClient);
  Vault::Sys::Raw raw(vaultClient);
  Vault::Sys::Sealwrap sealwrap(vaultClient);
  Vault::Sys::Tools tools(vaultClient);

  struct Call {
    std::function<std::optional<std::string>()> call;
    std::string method;
    std::string path;
  };
  const std::vector<Call> calls{
      {[&] { return kerberos.configure(none); }, "POST",
       "auth/kerberos/config"},
      {[&] { return kerberos.readConfig(); }, "GET", "auth/kerberos/config"},
      {[&] { return kerberos.configureLdap(none); }, "POST",
       "auth/kerberos/config/ldap"},
      {[&] { return kerberos.readLdapConfig(); }, "GET",
       "auth/kerberos/config/ldap"},
      {[&] { return kerberos.listGroups(); }, "LIST", "auth/kerberos/groups"},
      {[&] { return kerberos.readGroup(Vault::Path{"n"}); }, "GET",
       "auth/kerberos/groups/n"},
      {[&] { return kerberos.createGroup(Vault::Path{"n"}, none); }, "POST",
       "auth/kerberos/groups/n"},
      {[&] { return kerberos.updateGroup(Vault::Path{"n"}, none); }, "POST",
       "auth/kerberos/groups/n"},
      {[&] { return kerberos.deleteGroup(Vault::Path{"n"}); }, "DEL",
       "auth/kerberos/groups/n"},
      {[&] { return kerberos.login(none); }, "POST", "auth/kerberos/login"},
      {[&] { return lookup.lookupEntity(none); }, "POST",
       "identity/lookup/entity"},
      {[&] { return lookup.lookupGroup(none); }, "POST",
       "identity/lookup/group"},
      {[&] { return audit.read(); }, "GET", "sys/audit"},
      {[&] { return audit.enable(Vault::Path{"n"}, none, none); }, "PUT",
       "sys/audit/n"},
      {[&] { return audit.disable(Vault::Path{"n"}); }, "DEL", "sys/audit/n"},
      {[&] { return auditing.list(); }, "GET",
       "sys/config/auditing/request-headers"},
      {[&] { return auditing.read(Vault::Path{"n"}); }, "GET",
       "sys/config/auditing/request-headers/n"},
      {[&] { return auditing.create(Vault::Path{"n"}, none); }, "PUT",
       "sys/config/auditing/request-headers/n"},
      {[&] { return auditing.update(Vault::Path{"n"}, none); }, "PUT",
       "sys/config/auditing/request-headers/n"},
      {[&] { return auditing.del(Vault::Path{"n"}); }, "DEL",
       "sys/config/auditing/request-headers/n"},
      {[&] { return controlGroup.read(); }, "GET", "sys/config/control-group"},
      {[&] { return controlGroup.configure(none); }, "PUT",
       "sys/config/control-group"},
      {[&] { return controlGroup.del(); }, "DEL", "sys/config/control-group"},
      {[&] { return controlGroup.authorize(none); }, "POST",
       "sys/control-group/authorize"},
      {[&] { return controlGroup.request(none); }, "POST",
       "sys/control-group/request"},
      {[&] { return generateRoot.read(); }, "GET", "sys/generate-root/attempt"},
      {[&] { return generateRoot.start(none); }, "PUT",
       "sys/generate-root/attempt"},
      {[&] { return generateRoot.cancel(); }, "DEL",
       "sys/generate-root/attempt"},
      {[&] { return generateRoot.update(none); }, "PUT",
       "sys/generate-root/update"},
      {[&] { return init.read(); }, "GET", "sys/init"},
      {[&] { return init.start(none); }, "PUT", "sys/init"},
      {[&] { return leases.read(none); }, "PUT", "sys/leases/lookup"},
      {[&] { return leases.list(Vault::Path{"n"}); }, "LIST",
       "sys/leases/lookup/n"},
      {[&] { return leases.renew(none); }, "PUT", "sys/leases/renew"},
      {[&] { return leases.revoke(none); }, "PUT", "sys/leases/revoke"},
      {[&] { return leases.revokeForce(Vault::Path{"n"}, none); }, "PUT",
       "sys/leases/revoke-force/n"},
      {[&] { return leases.revokePrefix(Vault::Path{"n"}, none); }, "PUT",
       "sys/leases/revoke-prefix/n"},
      {[&] { return leases.tidy(none); }, "POST", "sys/leases/tidy"},
      {[&] { return namespaces.list(); }, "LIST", "sys/namespaces/"},
      {[&] { return namespaces.read(Vault::Path{"n"}); }, "GET",
       "sys/namespaces/n"},
      {[&] { return namespaces.create(Vault::Path{"n"}, none); }, "POST",
       "sys/namespaces/n"},
      {[&] { return namespaces.del(Vault::Path{"n"}); }, "DEL",
       "sys/namespaces/n"},
      {[&] { return acl.list(); }, "LIST", "sys/policies/acl/"},
      {[&] { return acl.read(Vault::Path{"n"}); }, "GET", "sys/policies/acl/n"},
      {[&] { return acl.create(Vault::Path{"n"}, none); }, "PUT",
       "sys/policies/acl/n"},
      {[&] { return acl.update(Vault::Path{"n"}, none); }, "PUT",
       "sys/policies/acl/n"},
      {[&] { return acl.del(Vault::Path{"n"}); }, "DEL", "sys/policies/acl/n"},
      {[&] { return rgp.list(); }, "LIST", "sys/policies/rgp/"},
      {[&] { return rgp.read(Vault::Path{"n"}); }, "GET", "sys/policies/rgp/n"},
      {[&] { return rgp.create(Vault::Path{"n"}, none); }, "PUT",
       "sys/policies/rgp/n"},
      {[&] { return rgp.update(Vault::Path{"n"}, none); }, "PUT",
       "sys/policies/rgp/n"},
      {[&] { return rgp.del(Vault::Path{"n"}); }, "DEL", "sys/policies/rgp/n"},
      {[&] { return egp.list(); }, "LIST", "sys/policies/egp/"},
      {[&] { return egp.read(Vault::Path{"n"}); }, "GET", "sys/policies/egp/n"},
      {[&] { return egp.create(Vault::Path{"n"}, none); }, "PUT",
       "sys/policies/egp/n"},
      {[&] { return egp.update(Vault::Path{"n"}, none); }, "PUT",
       "sys/policies/egp/n"},
      {[&] { return egp.del(Vault::Path{"n"}); }, "DEL", "sys/policies/egp/n"},
      {[&] { return policy.list(); }, "GET", "sys/policy/"},
      {[&] { return policy.read(Vault::Path{"n"}); }, "GET", "sys/policy/n"},
      {[&] { return policy.create(Vault::Path{"n"}, none); }, "PUT",
       "sys/policy/n"},
      {[&] { return policy.update(Vault::Path{"n"}, none); }, "PUT",
       "sys/policy/n"},
      {[&] { return policy.del(Vault::Path{"n"}); }, "DEL", "sys/policy/n"},
      {[&] { return pprof.index(); }, "GET", "sys/pprof/"},
      {[&] { return pprof.cmdline(); }, "GET", "sys/pprof/cmdline"},
      {[&] { return pprof.goroutine(); }, "GET", "sys/pprof/goroutine"},
      {[&] { return pprof.heap(); }, "GET", "sys/pprof/heap"},
      {[&] { return pprof.profile(); }, "GET", "sys/pprof/profile"},
      {[&] { return pprof.symbol(); }, "GET", "sys/pprof/symbol"},
      {[&] { return pprof.trace(); }, "GET", "sys/pprof/trace"},
      {[&] { return raw.list(Vault::Path{"n"}); }, "LIST", "sys/raw/n"},
      {[&] { return raw.read(Vault::Path{"n"}); }, "GET", "sys/raw/n"},
      {[&] { return raw.create(Vault::Path{"n"}, none); }, "PUT", "sys/raw/n"},
      {[&] { return raw.update(Vault::Path{"n"}, none); }, "PUT", "sys/raw/n"},
      {[&] { return raw.del(Vault::Path{"n"}); }, "DEL", "sys/raw/n"},
      {[&] { return sealwrap.read(); }, "GET", "sys/sealwrap/rewrap"},
      {[&] { return sealwrap.start(); }, "POST", "sys/sealwrap/rewrap"},
      {[&] { return tools.random(Vault::Path{"16"}, none); }, "POST",
       "sys/tools/random/16"},
      {[&] { return tools.hash(Vault::Algorithms::SHA2_256, none); }, "POST",
       "sys/tools/hash/sha2-256"},
  };

  for (const auto &call : calls) {
    INFO(call.method << " " << call.path);
    httpClient.Reset();
    REQUIRE(call.call());
    REQUIRE(httpClient.lastMethod() == call.method);
    REQUIRE(httpClient.lastUrl() == url(call.path));
  }
}

// The calls that only the integration tests made before.
TEST_CASE("Endpoints#integration-tested calls use the documented methods and "
          "URLs") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Parameters none{};
  Vault::Sys sys(vaultClient);
  Vault::Sys::Auth auth(vaultClient);
  Vault::Sys::Mounts mounts(vaultClient);
  Vault::Sys::UI ui(vaultClient);
  Vault::Tokens tokens(vaultClient);
  Vault::AppRole appRole(vaultClient);
  Vault::UserPass userPass(vaultClient);
  Vault::GitHub github(vaultClient);
  Vault::Okta okta(vaultClient);
  Vault::Radius radius(vaultClient);
  Vault::OCI oci(vaultClient);
  Vault::Tls tls(vaultClient);
  Vault::Cubbyhole cubbyhole(vaultClient);
  Vault::Database database(vaultClient);
  Vault::KeyValue kv(vaultClient);
  Vault::KeyValue kv1(vaultClient, Vault::SecretMount{"kv"},
                      Vault::KeyValue::Version::v1);
  Vault::Pki pki(vaultClient);
  Vault::RabbitMq rabbitmq(vaultClient);
  Vault::SSH ssh(vaultClient);
  Vault::Totp totp(vaultClient);
  Vault::Transit transit(vaultClient);
  Vault::Nomad nomad(vaultClient);
  Vault::Consul consul(vaultClient);
  Vault::AliCloud::Secrets alicloud(vaultClient);

  struct Call {
    std::function<std::optional<std::string>()> call;
    std::string method;
    std::string path;
  };
  const std::vector<Call> calls{
      {[&] { return sys.leader(); }, "GET", "sys/leader"},
      {[&] { return sys.health(); }, "GET", "sys/health"},
      {[&] { return sys.wrap(none, Vault::TTL{60}); }, "POST",
       "sys/wrapping/wrap"},
      {[&] { return sys.lookup(Vault::Token{"t"}); }, "POST",
       "sys/wrapping/lookup"},
      {[&] { return sys.rewrap(Vault::Token{"t"}); }, "POST",
       "sys/wrapping/rewrap"},
      {[&] { return auth.list(); }, "GET", "sys/auth"},
      {[&] { return auth.enable(Vault::Path{"n"}, none); }, "POST",
       "sys/auth/n"},
      {[&] { return auth.disable(Vault::Path{"n"}); }, "DEL", "sys/auth/n"},
      {[&] { return auth.readTuning(Vault::Path{"n"}); }, "GET",
       "sys/auth/n/tune"},
      {[&] { return auth.tune(Vault::Path{"n"}, none); }, "POST",
       "sys/auth/n/tune"},
      {[&] { return mounts.enable(Vault::SecretMount{"n"}, none, none, none); },
       "POST", "sys/mounts/n"},
      {[&] { return mounts.disable(Vault::SecretMount{"n"}); }, "DEL",
       "sys/mounts/n"},
      {[&] { return ui.configure(Vault::Path{"n"}, none); }, "PUT",
       "sys/config/ui/headers/n"},
      {[&] { return ui.del(Vault::Path{"n"}); }, "DEL",
       "sys/config/ui/headers/n"},
      {[&] { return tokens.listAccessors(); }, "LIST", "auth/token/accessors"},
      {[&] { return tokens.createToken(none); }, "POST", "auth/token/create"},
      {[&] { return tokens.createTokenOrphan(none); }, "POST",
       "auth/token/create-orphan"},
      {[&] { return tokens.createTokenWithRole(Vault::Path{"n"}, none); },
       "POST", "auth/token/create/n"},
      {[&] { return tokens.createWrappedToken(none, Vault::TTL{60}); }, "POST",
       "auth/token/create"},
      {[&] { return tokens.lookupToken(none); }, "POST", "auth/token/lookup"},
      {[&] { return tokens.lookupTokenSelf(); }, "GET",
       "auth/token/lookup-self"},
      {[&] { return tokens.lookupTokenAccessor(none); }, "POST",
       "auth/token/lookup-accessor"},
      {[&] { return tokens.renewToken(none); }, "POST", "auth/token/renew"},
      {[&] { return tokens.renewTokenSelf(none); }, "POST",
       "auth/token/renew-self"},
      {[&] { return tokens.renewTokenAccessor(none); }, "POST",
       "auth/token/renew-accessor"},
      {[&] { return tokens.revokeToken(none); }, "POST", "auth/token/revoke"},
      {[&] { return tokens.revokeTokenSelf(); }, "POST",
       "auth/token/revoke-self"},
      {[&] { return tokens.revokeTokenAccessor(none); }, "POST",
       "auth/token/revoke-accessor"},
      {[&] { return tokens.revokeTokenAndOrphanChildren(none); }, "POST",
       "auth/token/revoke-orphan"},
      {[&] { return tokens.readTokenRole(Vault::Path{"n"}); }, "GET",
       "auth/token/roles/n"},
      {[&] { return tokens.listTokenRoles(); }, "LIST", "auth/token/roles"},
      {[&] { return tokens.createTokenRole(Vault::Path{"n"}, none); }, "POST",
       "auth/token/roles/n"},
      {[&] { return tokens.deleteTokenRole(Vault::Path{"n"}); }, "DEL",
       "auth/token/roles/n"},
      {[&] { return tokens.tidyTokens(); }, "POST", "auth/token/tidy"},
      {[&] { return appRole.create(Vault::Path{"n"}, none); }, "POST",
       "auth/approle/role/n"},
      {[&] { return appRole.getRoleId(Vault::Path{"n"}); }, "GET",
       "auth/approle/role/n/role-id"},
      {[&] { return appRole.generateSecretId(Vault::Path{"n"}, none); }, "POST",
       "auth/approle/role/n/secret-id"},
      {[&] { return appRole.listSecretAccessors(Vault::Path{"n"}); }, "LIST",
       "auth/approle/role/n/secret-id"},
      {[&] { return userPass.createUser(Vault::Path{"n"}, none); }, "POST",
       "auth/userpass/users/n"},
      {[&] { return userPass.deleteUser(Vault::Path{"n"}); }, "DEL",
       "auth/userpass/users/n"},
      {[&] { return userPass.listUsers(); }, "LIST", "auth/userpass/users"},
      {[&] { return userPass.login(Vault::Path{"n"}, none); }, "POST",
       "auth/userpass/login/n"},
      {[&] { return github.configure(none); }, "POST", "auth/github/config"},
      {[&] { return github.mapGithubTeams(Vault::Path{"n"}, none); }, "POST",
       "auth/github/map/teams/n"},
      {[&] { return github.mapGithubUsers(Vault::Path{"n"}, none); }, "POST",
       "auth/github/map/users/n"},
      {[&] { return okta.registerUser(Vault::Path{"n"}, none); }, "POST",
       "auth/okta/users/n"},
      {[&] { return okta.registerGroup(Vault::Path{"n"}, none); }, "POST",
       "auth/okta/groups/n"},
      {[&] { return radius.registerUser(Vault::Path{"n"}, none); }, "POST",
       "auth/radius/users/n"},
      {[&] { return radius.configure(none); }, "POST", "auth/radius/config"},
      {[&] { return okta.configure(none); }, "POST", "auth/okta/config"},
      {[&] { return oci.configure(none); }, "POST", "auth/oci/config"},
      {[&] { return oci.readConfig(); }, "GET", "auth/oci/config"},
      {[&] { return tls.configure(none); }, "POST", "auth/cert/config"},
      {[&] { return cubbyhole.create(Vault::Path{"n"}, none); }, "POST",
       "cubbyhole/n"},
      {[&] { return cubbyhole.read(Vault::Path{"n"}); }, "GET", "cubbyhole/n"},
      {[&] { return cubbyhole.list(Vault::Path{"n"}); }, "LIST", "cubbyhole/n"},
      {[&] { return cubbyhole.del(Vault::Path{"n"}); }, "DEL", "cubbyhole/n"},
      {[&] { return database.configureConnection(Vault::Path{"n"}, none); },
       "POST", "database/config/n"},
      {[&] { return database.createRole(Vault::Path{"n"}, none); }, "POST",
       "database/roles/n"},
      {[&] { return database.deleteRole(Vault::Path{"n"}); }, "DEL",
       "database/roles/n"},
      {[&] { return database.generateCredentials(Vault::Path{"n"}); }, "GET",
       "database/creds/n"},
      {[&] { return kv.list(Vault::Path{"n"}); }, "LIST", "secret/metadata/n"},
      {[&] { return kv.del(Vault::Path{"n"}); }, "DEL", "secret/data/n"},
      {[&] { return kv.del(Vault::Path{"n"}, {1}); }, "POST",
       "secret/delete/n"},
      {[&] { return kv.updateConfig(none); }, "POST", "secret/config"},
      {[&] { return kv.readMetadata(Vault::Path{"n"}); }, "GET",
       "secret/metadata/n"},
      {[&] { return kv.updateMetadata(Vault::Path{"n"}, none); }, "POST",
       "secret/metadata/n"},
      {[&] { return kv.deleteMetadata(Vault::Path{"n"}); }, "DEL",
       "secret/metadata/n"},
      {[&] { return kv.readSubkeys(Vault::Path{"n"}); }, "GET",
       "secret/subkeys/n"},
      {[&] { return kv1.list(Vault::Path{"n"}); }, "LIST", "kv/n"},
      {[&] { return kv1.del(Vault::Path{"n"}); }, "DEL", "kv/n"},
      {[&] {
         return pki.generateRoot(Vault::RootCertificateTypes::INTERNAL, none);
       },
       "POST", "pki/root/generate/internal"},
      {[&] { return pki.setUrls(none); }, "POST", "pki/config/urls"},
      {[&] { return pki.createRole(Vault::Path{"n"}, none); }, "POST",
       "pki/roles/n"},
      {[&] { return pki.readRole(Vault::Path{"n"}); }, "GET", "pki/roles/n"},
      {[&] { return pki.issue(Vault::Path{"n"}, none); }, "POST",
       "pki/issue/n"},
      {[&] { return pki.listCertificates(); }, "LIST", "pki/certs"},
      {[&] { return pki.readCertificate(Vault::Path{"n"}); }, "GET",
       "pki/cert/n"},
      {[&] { return pki.readCrlConfiguration(); }, "GET", "pki/config/crl"},
      {[&] { return pki.setCrlConfiguration(none); }, "POST", "pki/config/crl"},
      {[&] { return pki.rotateCrl(); }, "GET", "pki/crl/rotate"},
      {[&] { return pki.revokeCertificate(none); }, "POST", "pki/revoke"},
      {[&] { return rabbitmq.configureConnection(none); }, "POST",
       "rabbitmq/config/connection"},
      {[&] { return rabbitmq.configureLease(none); }, "POST",
       "rabbitmq/config/lease"},
      {[&] { return rabbitmq.createRole(Vault::Path{"n"}, none); }, "POST",
       "rabbitmq/roles/n"},
      {[&] { return rabbitmq.deleteRole(Vault::Path{"n"}); }, "DEL",
       "rabbitmq/roles/n"},
      {[&] { return rabbitmq.generateCredentials(Vault::Path{"n"}); }, "GET",
       "rabbitmq/creds/n"},
      {[&] { return ssh.configureCA(none); }, "POST", "ssh/config/ca"},
      {[&] { return ssh.createRole(Vault::Path{"n"}, none); }, "POST",
       "ssh/roles/n"},
      {[&] { return ssh.deleteRole(Vault::Path{"n"}); }, "DEL", "ssh/roles/n"},
      {[&] { return ssh.readPublicKey(); }, "GET", "ssh/public_key"},
      {[&] { return totp.create(Vault::Path{"n"}, none); }, "POST",
       "totp/keys/n"},
      {[&] { return totp.read(Vault::Path{"n"}); }, "GET", "totp/keys/n"},
      {[&] { return totp.list(); }, "LIST", "totp/keys"},
      {[&] { return totp.del(Vault::Path{"n"}); }, "DEL", "totp/keys/n"},
      {[&] { return totp.generate(Vault::Path{"n"}); }, "GET", "totp/code/n"},
      {[&] { return totp.validate(Vault::Path{"n"}, none); }, "POST",
       "totp/code/n"},
      {[&] { return transit.createKey(Vault::Path{"n"}, none); }, "POST",
       "transit/keys/n"},
      {[&] { return transit.readKey(Vault::Path{"n"}); }, "GET",
       "transit/keys/n"},
      {[&] { return transit.deleteKey(Vault::Path{"n"}); }, "DEL",
       "transit/keys/n"},
      {[&] { return transit.updateKeyConfiguration(Vault::Path{"n"}, none); },
       "POST", "transit/keys/n/config"},
      {[&] { return transit.encrypt(Vault::Path{"n"}, none); }, "POST",
       "transit/encrypt/n"},
      {[&] { return transit.generateDataKey(Vault::Path{"n"}, none); }, "POST",
       "transit/datakey/plaintext/n"},
      {[&] { return transit.generateWrappedDataKey(Vault::Path{"n"}, none); },
       "POST", "transit/datakey/wrapped/n"},
      {[&] { return transit.generateRandomBytes(16, none); }, "POST",
       "transit/random/16"},
      {[&] { return transit.hash(Vault::Algorithms::SHA2_256, none); }, "POST",
       "transit/hash/sha2-256"},
      {[&] {
         return transit.hmac(Vault::Path{"n"}, Vault::Algorithms::SHA2_256,
                             none);
       },
       "POST", "transit/hmac/n/sha2-256"},
      {[&] { return transit.backup(Vault::Path{"n"}); }, "GET",
       "transit/backup/n"},
      {[&] { return nomad.configureAccess(none); }, "POST",
       "nomad/config/access"},
      {[&] { return nomad.readLeaseConfiguration(); }, "GET",
       "nomad/config/lease"},
      {[&] { return consul.configure(none); }, "POST", "consul/config/access"},
      {[&] { return alicloud.createConfig(none); }, "POST", "alicloud/config"},
  };

  for (const auto &call : calls) {
    INFO(call.method << " " << call.path);
    httpClient.Reset();
    REQUIRE(call.call());
    REQUIRE(httpClient.lastMethod() == call.method);
    REQUIRE(httpClient.lastUrl() == url(call.path));
  }
}

TEST_CASE("HttpConsumer#failed requests") {
  const Vault::Url url{"https://localhost:8200/v1/secret/data/a"};
  const Vault::Parameters none{};
  const Vault::JsonProducer producer = [](const Vault::Parameters &) {
    return std::string{"{}"};
  };
  const Vault::CurlHeaderCallback headers = [](curl_slist *chunk) {
    return chunk;
  };
  using Request =
      std::function<std::optional<std::string>(const Vault::Client &)>;
  const std::vector<std::pair<std::string, Request>> requests = {
      {"get", [&](auto &c) { return Vault::HttpConsumer::get(c, url); }},
      {"list", [&](auto &c) { return Vault::HttpConsumer::list(c, url); }},
      {"post",
       [&](auto &c) { return Vault::HttpConsumer::post(c, url, none); }},
      {"post options",
       [&](auto &c) {
         return Vault::HttpConsumer::post(c, url, none, none, none);
       }},
      {"post producer",
       [&](auto &c) {
         return Vault::HttpConsumer::post(c, url, none, producer);
       }},
      {"post headers",
       [&](auto &c) {
         return Vault::HttpConsumer::post(c, url, none, headers);
       }},
      {"put", [&](auto &c) { return Vault::HttpConsumer::put(c, url, none); }},
      {"put options",
       [&](auto &c) { return Vault::HttpConsumer::put(c, url, none, none); }},
      {"put producer",
       [&](auto &c) {
         return Vault::HttpConsumer::put(c, url, none, producer);
       }},
      {"del", [&](auto &c) { return Vault::HttpConsumer::del(c, url); }},
      {"del body",
       [&](auto &c) { return Vault::HttpConsumer::del(c, url, none); }},
      {"patch",
       [&](auto &c) { return Vault::HttpConsumer::patch(c, url, none); }},
      {"patch producer",
       [&](auto &c) {
         return Vault::HttpConsumer::patch(c, url, none, producer);
       }},
      {"postRaw",
       [&](auto &c) { return Vault::HttpConsumer::postRaw(c, url, "raw"); }},
  };

  SECTION("an error response returns nothing and reaches the callback") {
    std::optional<long> reported;
    auto strategy = SuccessfulAuth();
    auto httpClient = MockHttpClient(config, [&](const Vault::HttpResponse &r) {
      reported = r.statusCode.value();
    });
    auto vaultClient = MockVaultClient(config, strategy, httpClient);
    httpClient.SetResponse(Vault::HttpResponse{
        Vault::HttpResponseStatusCode{403}, Vault::HttpResponseUrl{url.value()},
        Vault::HttpResponseBodyString{R"({"errors":["permission denied"]})"}});

    for (const auto &[name, request] : requests) {
      INFO(name);
      reported.reset();
      REQUIRE_FALSE(request(vaultClient));
      REQUIRE(reported == 403);
    }
  }

  SECTION("no response returns nothing") {
    auto strategy = SuccessfulAuth();
    auto httpClient = MockHttpClient(config);
    auto vaultClient = MockVaultClient(config, strategy, httpClient);
    httpClient.SetResponse(std::nullopt);

    for (const auto &[name, request] : requests) {
      INFO(name);
      REQUIRE_FALSE(request(vaultClient));
    }
  }

  SECTION("an unauthenticated client sends nothing") {
    auto strategy = FailedAuth();
    auto httpClient = MockHttpClient(config);
    auto vaultClient = MockVaultClient(config, strategy, httpClient);
    httpClient.SetResponse(okResponse("{}"));

    for (const auto &[name, request] : requests) {
      INFO(name);
      httpClient.Reset();
      REQUIRE_FALSE(request(vaultClient));
      REQUIRE(httpClient.lastMethod().empty());
    }

    // The unauthenticated helpers send anyway.
    REQUIRE(Vault::HttpConsumer::unauthenticated_get(vaultClient, url));
    REQUIRE(httpClient.lastMethod() == "GET");
    REQUIRE(Vault::HttpConsumer::unauthenticated_post(vaultClient, url, none));
    REQUIRE(httpClient.lastMethod() == "POST");
  }
}

TEST_CASE("TlsStrategy#logs in with a certificate at its mount") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse(R"({"auth":{"client_token":"t"}})"));
  const auto url = [&](const std::string &path) {
    return vaultClient.getUrl("/v1/", Vault::Path{path}).value();
  };
  const Vault::Certificate cert{"cert.pem"};
  const Vault::Certificate key{"key.pem"};

  auto response = Vault::TlsStrategy(cert, key).authenticate(vaultClient);
  REQUIRE(response);
  REQUIRE(response->token.value() == "t");
  REQUIRE(httpClient.lastUrl() == url("auth/cert/login"));

  REQUIRE(Vault::TlsStrategy(cert, key, Vault::Path{"/mtls/"})
              .authenticate(vaultClient));
  REQUIRE(httpClient.lastUrl() == url("auth/mtls/login"));
}

TEST_CASE("KeyValue#v1 sends the secret as the body, v2 under data") {
  auto strategy = SuccessfulAuth();
  auto httpClient = MockHttpClient(config);
  auto vaultClient = MockVaultClient(config, strategy, httpClient);
  httpClient.SetResponse(okResponse("{}"));
  const Vault::Path path{"a"};

  Vault::KeyValue v1(vaultClient, Vault::KeyValue::Version::v1);
  REQUIRE(v1.create(path, {{"foo", "bar"}}));
  REQUIRE(httpClient.lastBody() == R"({"foo":"bar"})");
  REQUIRE(v1.update(path, {{"foo", "bar"}}));
  REQUIRE(httpClient.lastMethod() == "PUT");
  REQUIRE(httpClient.lastBody() == R"({"foo":"bar"})");

  Vault::KeyValue v2(vaultClient);
  REQUIRE(v2.create(path, {{"foo", "bar"}}));
  REQUIRE(httpClient.lastBody() == R"({"data":{"foo":"bar"}})");
}
