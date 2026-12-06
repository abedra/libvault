#pragma once

#include <curl/curl.h>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <ostream>
#include <sstream>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

// On Windows, a program using libvault as a DLL must import its polymorphic
// classes with __declspec(dllimport): otherwise constructors compiled into
// the program (inline or implicit ones) set the vtable pointer to the
// import stub instead of the vtable, and virtual calls crash. Static builds
// define LIBVAULT_STATIC; CMake, pkg-config and Conan pass it to consumers.
#if defined(_WIN32) && !defined(LIBVAULT_STATIC)
#ifdef LIBVAULT_BUILDING
#define LIBVAULT_API __declspec(dllexport)
#else
#define LIBVAULT_API __declspec(dllimport)
#endif
#else
#define LIBVAULT_API
#endif

#ifdef _MSC_VER
// Exported classes have standard library members, which are not exported.
#pragma warning(push)
#pragma warning(disable : 4251 4275)
#endif

namespace Vault {
template <typename Name, typename T> struct Tiny {
  Tiny() noexcept(std::is_nothrow_constructible_v<T>) = default;
  explicit Tiny(const T &value) noexcept(
      std::is_nothrow_copy_constructible_v<T>)
      : value_(value) {}
  explicit Tiny(T &&value) noexcept(std::is_nothrow_move_constructible_v<T>)
      : value_(std::move(value)) {}

  friend std::ostream &operator<<(std::ostream &os, const Tiny &object) {
    return os << object.value();
  }
  friend std::string operator+(const Tiny &tiny, const Tiny &other) {
    return tiny.value() + other.value();
  }
  template <typename U>
  friend std::string operator+(const Tiny &tiny, const Tiny<U, T> &other) {
    return tiny.value() + other.value();
  }
  friend std::string operator+(const Tiny &tiny, const char *string) {
    return tiny.toString() + string;
  }
  friend std::string operator+(const char *string, const Tiny &tiny) {
    return string + tiny.toString();
  }
  friend std::string operator+(const Tiny &tiny, const std::string &string) {
    return tiny.toString() + string;
  }
  friend std::string operator+(const std::string &string, const Tiny &tiny) {
    return string + tiny.toString();
  }

  explicit operator const T &() const noexcept { return value(); }

  [[nodiscard]] std::string toString() const {
    std::ostringstream ss;
    ss << value();
    return ss.str();
  }

  [[nodiscard]] bool empty() const noexcept { return value_.empty(); }
  [[nodiscard]] const T &value() const noexcept { return value_; }

protected:
  T value_;
};

#define LIBVAULT_TINY_STRING(Name)                                             \
  struct Name##Detail {};                                                      \
  using Name = Tiny<Name##Detail, std::string>;

#define LIBVAULT_TINY_LONG(Name)                                               \
  struct Name##Detail {};                                                      \
  using Name = Tiny<Name##Detail, int64_t>;

LIBVAULT_TINY_STRING(Algorithm)
LIBVAULT_TINY_STRING(Certificate)
LIBVAULT_TINY_STRING(Host)
LIBVAULT_TINY_STRING(HttpResponseBodyString)
LIBVAULT_TINY_STRING(HttpResponseUrl)
LIBVAULT_TINY_STRING(KeyType)
LIBVAULT_TINY_STRING(Namespace)
LIBVAULT_TINY_STRING(Path)
LIBVAULT_TINY_STRING(Port)
LIBVAULT_TINY_STRING(RoleId)
LIBVAULT_TINY_STRING(RootCertificateType)
LIBVAULT_TINY_STRING(SecretId)
LIBVAULT_TINY_STRING(SecretMount)
LIBVAULT_TINY_STRING(Token)
LIBVAULT_TINY_STRING(Url)
LIBVAULT_TINY_STRING(Jwt)

LIBVAULT_TINY_LONG(Timeout)
LIBVAULT_TINY_LONG(Threshold)
LIBVAULT_TINY_LONG(HttpResponseStatusCode)
LIBVAULT_TINY_LONG(TTL)
LIBVAULT_TINY_LONG(SecretVersion)

#undef LIBVAULT_TINY_STRING
#undef LIBVAULT_TINY_LONG

namespace Algorithms {
static const Vault::Algorithm SHA1 = Vault::Algorithm{"sha1"};
static const Vault::Algorithm SHA2_224 = Vault::Algorithm{"sha2-224"};
static const Vault::Algorithm SHA2_256 = Vault::Algorithm{"sha2-256"};
static const Vault::Algorithm SHA2_384 = Vault::Algorithm{"sha2-384"};
static const Vault::Algorithm SHA2_512 = Vault::Algorithm{"sha2-512"};
} // namespace Algorithms

namespace RootCertificateTypes {
static const Vault::RootCertificateType INTERNAL =
    Vault::RootCertificateType("internal");
static const Vault::RootCertificateType EXPORTED =
    Vault::RootCertificateType("exported");
} // namespace RootCertificateTypes

namespace KeyTypes {
static const Vault::KeyType ENCRYPTION_KEY = Vault::KeyType{"encryption-key"};
static const Vault::KeyType SIGNING_KEY = Vault::KeyType{"signing-key"};
static const Vault::KeyType HMAC_KEY = Vault::KeyType{"hmac-key"};
} // namespace KeyTypes

struct HttpResponse {
  HttpResponseStatusCode statusCode{};
  HttpResponseUrl url;
  HttpResponseBodyString body;
};

struct AuthenticationResponse {
  HttpResponseBodyString rawResponse;
  Token token;
};

class ConfigBuilder;
class Client;

// bool should be inserted as a string, because of a bug that got fixed in cpp20
// https://stackoverflow.com/questions/60681710/prefer-stdstring-in-stdvariantbool-stdstring-for-const-char
using Map = std::unordered_map<std::string, std::string>;
using ValueVariant =
    std::variant<std::string, int, std::vector<std::string>, Map>;
using Parameters = std::unordered_map<std::string, ValueVariant>;
using HttpErrorCallback = std::function<void(std::string)>;
using ResponseErrorCallback = std::function<void(const HttpResponse &)>;
using CurlSetupCallback = std::function<void(CURL *curl)>;
using CurlHeaderCallback = std::function<curl_slist *(curl_slist *chunk)>;
// Receives a streamed response a piece at a time. Return false to stop.
using StreamCallback = std::function<bool(const std::string &chunk)>;
using JsonProducer = std::function<std::string(const Parameters &parameters)>;
using NoArgJsonProducer = std::function<std::string()>;

class Base64 {
public:
  static bool is_base64(unsigned char c);
  static std::string encode(const std::string &value);
  static std::string encode(unsigned char const *bytes_to_encode,
                            unsigned int in_len);
  static std::string decode(std::string const &encoded_string);
};

class Config {
public:
  friend class ConfigBuilder;

  [[nodiscard]] bool getTls() const { return tls_; }
  [[nodiscard]] bool getDebug() const { return debug_; }
  [[nodiscard]] bool getVerify() const { return verify_; }
  [[nodiscard]] Timeout getConnectTimeout() const { return connectTimeout_; }
  [[nodiscard]] Timeout getRequestTimeout() const { return requestTimeout_; }
  [[nodiscard]] Timeout getLowSpeedTimeout() const { return lowSpeedTimeout_; }
  [[nodiscard]] Threshold getLowSpeedLimit() const { return lowSpeedLimit_; }
  [[nodiscard]] Host getHost() const { return host_; }
  [[nodiscard]] Port getPort() const { return port_; }
  [[nodiscard]] Namespace getNamespace() const { return ns_; }
  [[nodiscard]] std::filesystem::path getCaBundle() const { return caBundle_; }
  [[nodiscard]] std::string getTlsKeyExchangeGroups() const {
    return tlsKeyExchangeGroups_;
  }

private:
  Config()
      : tls_(true), debug_(false), verify_(true), connectTimeout_(Timeout{10}),
        requestTimeout_(Timeout{10}), lowSpeedTimeout_(Timeout{10}),
        lowSpeedLimit_(Threshold{60}), host_(Host{"localhost"}),
        port_(Port{"8200"}), ns_(""), caBundle_(), tlsKeyExchangeGroups_() {}

  bool tls_;
  bool debug_;
  bool verify_;
  Timeout connectTimeout_;
  Timeout requestTimeout_;
  Timeout lowSpeedTimeout_;
  Threshold lowSpeedLimit_;
  Host host_;
  Port port_;
  Namespace ns_;
  std::filesystem::path caBundle_;
  std::string tlsKeyExchangeGroups_;
};

class LIBVAULT_API HttpClient {
public:
  explicit HttpClient(Config config);

  HttpClient(Config config, HttpErrorCallback errorCallback,
             ResponseErrorCallback responseErrorCallback);
  virtual ~HttpClient() = default;

  [[nodiscard]] virtual std::optional<HttpResponse>
  get(const Url &url, const Token &token, const Namespace &ns) const;
  [[nodiscard]] virtual std::optional<HttpResponse>
  post(const Url &url, const Token &token, const Namespace &ns,
       const std::string &value) const;
  [[nodiscard]] virtual std::optional<HttpResponse>
  post(const Url &url, const Certificate &cert, const Certificate &key,
       const Namespace &ns) const;
  [[nodiscard]] virtual std::optional<HttpResponse>
  post(const Url &url, const Token &token, const Namespace &ns,
       const std::string &value,
       const CurlHeaderCallback &headerCallback) const;
  [[nodiscard]] virtual std::optional<HttpResponse>
  put(const Url &url, const Token &token, const Namespace &ns,
      const std::string &value) const;
  [[nodiscard]] virtual std::optional<HttpResponse>
  del(const Url &url, const Token &token, const Namespace &ns) const;
  // A DELETE with a body, such as cancelling a rekey, which takes a nonce.
  [[nodiscard]] virtual std::optional<HttpResponse>
  del(const Url &url, const Token &token, const Namespace &ns,
      const std::string &value) const;
  // Sent as application/merge-patch+json, which Vault requires for PATCH.
  [[nodiscard]] virtual std::optional<HttpResponse>
  patch(const Url &url, const Token &token, const Namespace &ns,
        const std::string &value) const;
  [[nodiscard]] virtual std::optional<HttpResponse>
  list(const Url &url, const Token &token, const Namespace &ns) const;
  // A GET whose response is passed to `callback` as it arrives, for endpoints
  // that stream, such as /sys/monitor. Runs until the server ends the
  // response or `callback` returns false, with no request timeout. A
  // successful response's body goes to `callback`, not into the result.
  [[nodiscard]] virtual std::optional<HttpResponse>
  stream(const Url &url, const Token &token, const Namespace &ns,
         const StreamCallback &callback) const;

  static bool is_success(std::optional<HttpResponse> response);
  void handleResponseError(const HttpResponse &value) const;

private:
  Config config_;
  HttpErrorCallback errorCallback_;
  ResponseErrorCallback responseErrorCallback_;

  [[nodiscard]] std::optional<HttpResponse>
  executeRequest(const Url &url, const Token &token, const Namespace &ns,
                 const CurlSetupCallback &callback,
                 const CurlHeaderCallback &headerCallback,
                 const HttpErrorCallback &errorCallback,
                 const std::string &contentType = "application/json",
                 const StreamCallback *sink = nullptr) const;

  struct CurlWrapper final {
    explicit CurlWrapper(const Vault::HttpErrorCallback &errorCallback) {
      curl_ = curl_easy_init();
      slist_ = nullptr;
      errorCallback_ = errorCallback;
    }

    ~CurlWrapper() {
      curl_easy_cleanup(curl_);
      curl_slist_free_all(slist_);
    }

    CurlWrapper(const CurlWrapper &) = delete;
    CurlWrapper &operator=(const CurlWrapper &) = delete;
    CurlWrapper(CurlWrapper &&) = delete;
    CurlWrapper &operator=(CurlWrapper &&) = delete;

    void appendHeader(const std::string &header) {
      slist_ = curl_slist_append(slist_, header.c_str());
    }

    void setupHeaders(const Vault::CurlHeaderCallback &curlHeaderCallback) {
      slist_ = curlHeaderCallback(slist_);
    }

    void setupOptions(const Vault::CurlSetupCallback &curlSetupCallback) {
      curlSetupCallback(curl_);
    }

    template <class A> void setOption(const CURLoption option, A value) {
      // curl_easy_setopt is variadic and reads integer options as long. Any
      // other integer type is read wrongly where it differs in size from long
      // (for example int64_t on Windows, where long is 32 bits).
      static_assert(std::is_same_v<A, long> || std::is_pointer_v<A>,
                    "curl options take a long or a pointer");
      curl_easy_setopt(curl_, option, value);
    }

    // Runs the request. With a `sink`, a successful response's body is passed
    // to it as it arrives rather than collected.
    [[nodiscard]] std::optional<Vault::HttpResponse>
    execute(const Vault::StreamCallback *sink = nullptr) const {
      if (curl_ == nullptr) {
        errorCallback_("curl_easy_init failed");
        return std::nullopt;
      }

      std::string buffer;
      StreamState state{curl_, sink, &buffer, false};

      if (sink != nullptr) {
        curl_easy_setopt(curl_, CURLOPT_WRITEFUNCTION, streamCallback);
        curl_easy_setopt(curl_, CURLOPT_WRITEDATA, &state);
      } else {
        curl_easy_setopt(curl_, CURLOPT_WRITEFUNCTION, writeCallback);
        curl_easy_setopt(curl_, CURLOPT_WRITEDATA, &buffer);
      }
      curl_easy_setopt(curl_, CURLOPT_HTTPHEADER, slist_);

      CURLcode res = curl_easy_perform(curl_);
      // A sink that asks to stop ends the transfer with a write error.
      const bool stopped = state.stopped && res == CURLE_WRITE_ERROR;
      if (res != CURLE_OK && !stopped) {
        errorCallback_(curl_easy_strerror(res));
        return std::nullopt;
      }

      long responseCode = 0; // CURLINFO_RESPONSE_CODE writes a long
      char *url = nullptr;
      curl_easy_getinfo(curl_, CURLINFO_RESPONSE_CODE, &responseCode);
      curl_easy_getinfo(curl_, CURLINFO_EFFECTIVE_URL, &url);

      return std::optional<Vault::HttpResponse>({
          Vault::HttpResponseStatusCode{responseCode},
          Vault::HttpResponseUrl{(url && *url) ? url
                                               : "<no response url returned>"},
          Vault::HttpResponseBodyString{buffer},
      });
    }

  private:
    CURL *curl_;
    curl_slist *slist_;
    Vault::HttpErrorCallback errorCallback_;

    static size_t writeCallback(void *contents, size_t size, size_t nmemb,
                                void *userp) {
      ((std::string *)userp)->append((char *)contents, size * nmemb); // NOLINT
      return size * nmemb;
    }

    struct StreamState {
      CURL *curl;
      const Vault::StreamCallback *sink;
      std::string *buffer;
      bool stopped;
    };

    static size_t streamCallback(void *contents, size_t size, size_t nmemb,
                                 void *userp) {
      auto *state = static_cast<StreamState *>(userp);
      const auto length = size * nmemb;
      const auto *data = static_cast<const char *>(contents);

      // An error response is collected as the body, as for any request.
      long responseCode = 0;
      curl_easy_getinfo(state->curl, CURLINFO_RESPONSE_CODE, &responseCode);
      if (responseCode < 200 || responseCode >= 300) {
        state->buffer->append(data, length);
        return length;
      }

      if (!(*state->sink)(std::string(data, length))) {
        state->stopped = true;
        return 0;
      }
      return length;
    }
  };
};

namespace TlsKeyExchangeGroups {
// X25519 combined with ML-KEM-768, which Vault offers by default. Needs a
// TLS library that implements it, such as OpenSSL 3.5 or later.
inline const std::string POST_QUANTUM = "X25519MLKEM768";
} // namespace TlsKeyExchangeGroups

class ConfigBuilder {
public:
  explicit operator Config &&() { return std::move(config_); }

  ConfigBuilder &withTlsEnabled(bool flag);
  ConfigBuilder &withDebug(bool flag);
  ConfigBuilder &withTlsVerification(bool flag);
  ConfigBuilder &withHost(Host host);
  ConfigBuilder &withPort(Port port);
  ConfigBuilder &withNamespace(Namespace ns);
  ConfigBuilder &withConnectTimeout(Timeout timeout);
  ConfigBuilder &withCaBundle(const std::filesystem::path &caBundle);
  ConfigBuilder &withRequestTimeout(Timeout timeout);
  ConfigBuilder &withLowSpeedTimeout(Timeout timeout);
  ConfigBuilder &withLowSpeedLimit(Threshold threshold);
  // Restricts the TLS key exchange to these groups, in order of preference,
  // separated by colons. With TlsKeyExchangeGroups::POST_QUANTUM, connecting
  // fails unless both sides negotiate a post-quantum hybrid key exchange,
  // instead of quietly falling back to a classical one. Leave unset to use
  // the TLS library's defaults.
  ConfigBuilder &withTlsKeyExchangeGroups(std::string groups);
  Config &build();

private:
  Config config_;
};

class LIBVAULT_API AuthenticationStrategy {
public:
  virtual ~AuthenticationStrategy() = default;
  virtual std::optional<AuthenticationResponse>
  authenticate(const Client &client) = 0;
};

// A Client authenticates with its AuthenticationStrategy when it is
// constructed, and keeps the strategy so it can authenticate again.
//
// Pass a temporary (or std::move a strategy) and the Client keeps its own
// copy of it; copies of the Client each get their own copy too:
//
//   Vault::Client client{config, Vault::AppRoleStrategy{roleId, secretId}};
//
// Pass a named strategy and the Client refers to it instead: the strategy
// must then outlive the Client and every copy of it.
class LIBVAULT_API Client {
  // Selects the owning constructors: an rvalue of a concrete strategy type.
  // Lvalues keep selecting the reference constructors, as before.
  template <class Strategy>
  using EnableIfOwned = std::enable_if_t<
      !std::is_lvalue_reference_v<Strategy> &&
      std::is_base_of_v<AuthenticationStrategy, std::decay_t<Strategy>>>;

  // Holds a Client's own copy of its strategy, and copies it when the Client
  // is copied. Empty when the Client refers to a caller-owned strategy.
  class OwnedStrategy {
  public:
    OwnedStrategy() = default;
    OwnedStrategy(const OwnedStrategy &other)
        : model_(other.model_ ? other.model_->clone() : nullptr) {}
    OwnedStrategy(OwnedStrategy &&) noexcept = default;
    OwnedStrategy &operator=(const OwnedStrategy &) = delete;
    OwnedStrategy &operator=(OwnedStrategy &&) = delete;
    ~OwnedStrategy() = default;

    template <class Strategy> static OwnedStrategy of(Strategy &&strategy) {
      using Concrete = std::decay_t<Strategy>;
      static_assert(std::is_copy_constructible_v<Concrete>,
                    "a strategy the Client keeps must be copyable, because "
                    "copying the Client copies it; otherwise pass a named "
                    "strategy that outlives the Client");
      OwnedStrategy owned;
      owned.model_ =
          std::make_unique<Model<Concrete>>(std::forward<Strategy>(strategy));
      return owned;
    }

    [[nodiscard]] AuthenticationStrategy *get() const {
      return model_ ? &model_->strategy() : nullptr;
    }

  private:
    struct Concept {
      virtual ~Concept() = default;
      [[nodiscard]] virtual std::unique_ptr<Concept> clone() const = 0;
      virtual AuthenticationStrategy &strategy() = 0;
    };

    template <class Concrete> struct Model final : Concept {
      explicit Model(Concrete strategy) : strategy_(std::move(strategy)) {}
      [[nodiscard]] std::unique_ptr<Concept> clone() const override {
        return std::make_unique<Model>(strategy_);
      }
      AuthenticationStrategy &strategy() override { return strategy_; }

      Concrete strategy_;
    };

    std::unique_ptr<Concept> model_;
  };

public:
  Client(const Client &other);
  Client(const Client &other, Token token);
  Client(Config &config, AuthenticationStrategy &authStrategy); // NOLINT
  Client(
      Config &config, AuthenticationStrategy &authStrategy, // NOLINT
      HttpErrorCallback httpErrorCallback,
      ResponseErrorCallback responseErrorCallback =
          []([[maybe_unused]] const HttpResponse &err) {});

  template <class Strategy, class = EnableIfOwned<Strategy>>
  Client(Config &config, Strategy &&authStrategy) // NOLINT
      : Client(config, OwnedStrategy::of(std::forward<Strategy>(authStrategy)),
               nullptr, HttpClient(config)) {}

  template <class Strategy, class = EnableIfOwned<Strategy>>
  Client(
      Config &config, Strategy &&authStrategy, // NOLINT
      HttpErrorCallback httpErrorCallback,
      ResponseErrorCallback responseErrorCallback =
          []([[maybe_unused]] const HttpResponse &err) {})
      : Client(config, OwnedStrategy::of(std::forward<Strategy>(authStrategy)),
               nullptr,
               HttpClient(config, std::move(httpErrorCallback),
                          std::move(responseErrorCallback))) {}

  Client &operator=(const Client &) = delete;
  virtual ~Client() = default;

  [[nodiscard]] virtual bool is_authenticated() const {
    return !token_.empty();
  }
  [[nodiscard]] virtual Url getUrl(const std::string &base,
                                   const Path &path) const;
  [[nodiscard]] virtual bool getDebug() const { return debug_; }
  [[nodiscard]] virtual bool getTls() const { return tls_; }
  [[nodiscard]] virtual Host getHost() const { return host_; }
  [[nodiscard]] virtual Port getPort() const { return port_; }
  [[nodiscard]] virtual Token getToken() const { return token_; }
  [[nodiscard]] virtual Namespace getNamespace() const { return namespace_; }
  [[nodiscard]] virtual const HttpClient &getHttpClient() const {
    return httpClient_;
  }
  [[nodiscard]] virtual AuthenticationStrategy &
  getAuthenticationStrategy() const {
    return authStrategy_;
  }
  [[nodiscard]] virtual std::filesystem::path getCaBundle() const {
    return caBundle_;
  }

private:
  // Every public constructor except the copies ends up here. Exactly one of
  // `owned` and `borrowed` holds the strategy.
  Client(Config &config, OwnedStrategy owned, AuthenticationStrategy *borrowed,
         HttpClient httpClient);

  bool debug_;
  bool tls_;
  Host host_;
  Port port_;
  Token token_;
  Namespace namespace_;
  HttpClient httpClient_;
  OwnedStrategy ownedStrategy_; // must precede authStrategy_
  AuthenticationStrategy &authStrategy_;
  std::filesystem::path caBundle_;
};

class HttpConsumer {
public:
  static std::optional<std::string> get(const Client &client, const Url &url);
  static std::optional<std::string> unauthenticated_get(const Client &client,
                                                        const Url &url);
  static std::optional<std::string> list(const Client &client, const Url &url);
  static std::optional<std::string> post(const Client &client, const Url &url,
                                         const Parameters &parameters);
  static std::optional<std::string>
  unauthenticated_post(const Client &client, const Url &url,
                       const Parameters &parameters);
  static std::optional<std::string> post(const Client &client, const Url &url,
                                         const Parameters &parameters,
                                         const Parameters &options,
                                         const Parameters &config);
  static std::optional<std::string> post(const Client &client, const Url &url,
                                         const Parameters &parameters,
                                         const JsonProducer &jsonProducer);
  static std::optional<std::string>
  post(const Client &client, const Url &url, const Parameters &parameters,
       const CurlHeaderCallback &headerCallback);
  static std::optional<std::string> put(const Client &client, const Url &url,
                                        const Parameters &parameters);
  static std::optional<std::string> put(const Client &client, const Url &url,
                                        const Parameters &parameters,
                                        const Parameters &options);
  static std::optional<std::string> put(const Client &client, const Url &url,
                                        const Parameters &parameters,
                                        const JsonProducer &jsonProducer);
  static std::optional<std::string> del(const Client &client, const Url &url);
  static std::optional<std::string> del(const Client &client, const Url &url,
                                        const Parameters &parameters);
  static std::optional<std::string> patch(const Client &client, const Url &url,
                                          const Parameters &parameters);
  // POSTs `body` as it is, rather than as JSON: for binary uploads such as a
  // raft snapshot.
  static std::optional<std::string>
  postRaw(const Client &client, const Url &url, const std::string &body);
  // Streams a GET to `callback`; see HttpClient::stream. Returns whether the
  // request succeeded.
  static bool stream(const Client &client, const Url &url,
                     const StreamCallback &callback);
  static std::optional<Vault::AuthenticationResponse>
  authenticate(const Client &client, const Url &url,
               const NoArgJsonProducer &jsonProducer);
  static std::optional<Vault::AuthenticationResponse>
  authenticate(const Client &client, const Url &url, const Certificate &cert,
               const Certificate &key);
};

class LIBVAULT_API TokenStrategy : public AuthenticationStrategy {
public:
  explicit TokenStrategy(Token token) : token_(std::move(token)) {}

  std::optional<AuthenticationResponse>
  authenticate([[maybe_unused]] const Client &vaultClient) override {
    return AuthenticationResponse{HttpResponseBodyString{""}, token_};
  }

private:
  Vault::Token token_;
};

class LIBVAULT_API AppRoleStrategy : public AuthenticationStrategy {
public:
  explicit AppRoleStrategy(RoleId roleId, SecretId secretId)
      : roleId_(std::move(roleId)), secretId_(std::move(secretId)),
        mount_(Path{"approle"}) {}
  explicit AppRoleStrategy(RoleId roleId, SecretId secretId, Path mount)
      : roleId_(std::move(roleId)), secretId_(std::move(secretId)),
        mount_(std::move(mount)) {}

  std::optional<AuthenticationResponse>
  authenticate(const Client &client) override;

private:
  Url getUrl(const Client &vaultClient, const Path &path);

  RoleId roleId_;
  SecretId secretId_;
  Path mount_;
};

class LIBVAULT_API WrappedSecretAppRoleStrategy
    : public AuthenticationStrategy {
public:
  WrappedSecretAppRoleStrategy(RoleId role_id, Token token);

  std::optional<AuthenticationResponse>
  authenticate(const Client &client) override;

private:
  RoleId roleId_;
  Token token_;
};

class LIBVAULT_API LdapStrategy : public AuthenticationStrategy {
public:
  LdapStrategy(std::string username, std::string password);

  std::optional<AuthenticationResponse>
  authenticate(const Client &client) override;

private:
  static Url getUrl(const Client &client, const Path &username);

  std::string username_;
  std::string password_;
};

class LIBVAULT_API TlsStrategy : public AuthenticationStrategy {
public:
  explicit TlsStrategy(Certificate cert, Certificate key)
      : cert_(std::move(cert)), key_(std::move(key)) {}

  std::optional<AuthenticationResponse>
  authenticate(const Client &client) override;

private:
  static Url getUrl(const Client &client);

  Certificate cert_;
  Certificate key_;
};

class LIBVAULT_API JwtStrategy : public AuthenticationStrategy {
public:
  JwtStrategy(RoleId role, Jwt jwt)
      : role_(std::move(role)), jwt_(std::move(jwt)), mount_(Path{"jwt"}) {}

  JwtStrategy(RoleId role, Jwt jwt, Path mount)
      : role_(std::move(role)), jwt_(std::move(jwt)), mount_(std::move(mount)) {
  }

  std::optional<AuthenticationResponse>
  authenticate(const Client &client) override;

private:
  Url getUrl(const Client &client, const Path &path);

  Vault::RoleId role_;
  Vault::Jwt jwt_;
  Vault::Path mount_;
};

class Ldap {
public:
  explicit Ldap(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> readConfig();
  std::optional<std::string> listGroups();
  std::optional<std::string> readGroup(const Path &path);
  std::optional<std::string> createGroup(const Path &path,
                                         const Parameters &parameters);
  std::optional<std::string> updateGroup(const Path &path,
                                         const Parameters &parameters);
  std::optional<std::string> deleteGroup(const Path &path);
  std::optional<std::string> listUsers();
  std::optional<std::string> readUser(const Path &path);
  std::optional<std::string> createUser(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> updateUser(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> deleteUser(const Path &path);
  std::optional<std::string> login(const Path &path,
                                   const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class KeyValue {
public:
  enum Version { v1, v2 };

  explicit KeyValue(const Client &client);

  KeyValue(const Client &client, Vault::SecretMount mount);
  KeyValue(const Client &client, KeyValue::Version version);
  KeyValue(const Client &client, Vault::SecretMount mount,
           KeyValue::Version version);

  std::optional<std::string> list(const Path &path);
  std::optional<std::string> read(const Path &path);
  std::optional<std::string> read(const Path &path,
                                  const SecretVersion &secretVersion);
  std::optional<std::string> create(const Path &path,
                                    const Parameters &parameters);
  std::optional<std::string> update(const Path &path,
                                    const Parameters &parameters);
  std::optional<std::string> del(const Path &path);
  std::optional<std::string> del(const Path &path,
                                 std::vector<int64_t> versions);
  std::optional<std::string> undelete(const Path &path,
                                      std::vector<int64_t> versions);
  std::optional<std::string> destroy(const Path &path,
                                     std::vector<int64_t> versions);
  std::optional<std::string> readConfig();
  std::optional<std::string> updateConfig(const Parameters &parameters);
  std::optional<std::string> readMetadata(const Path &path);
  std::optional<std::string> updateMetadata(const Path &path,
                                            const Parameters &parameters);
  std::optional<std::string> deleteMetadata(const Path &path);

private:
  Url getUrl(const Path &path);
  Url getMetadataUrl(const Path &path);

  const Client &client_;
  KeyValue::Version version_;
  Vault::SecretMount mount_;
};

class Transit {
public:
  explicit Transit(const Client &client) : client_(client) {}

  std::optional<std::string> createKey(const Path &path,
                                       const Parameters &parameters);
  std::optional<std::string> readKey(const Path &path);
  std::optional<std::string> deleteKey(const Path &path);
  std::optional<std::string> listKeys();
  std::optional<std::string>
  updateKeyConfiguration(const Path &path, const Parameters &parameters);
  std::optional<std::string> rotateKey(const Path &path);
  std::optional<std::string> exportKey(const KeyType &keyType, const Path &path,
                                       const Path &version);
  std::optional<std::string> encrypt(const Path &path,
                                     const Parameters &parameters);
  std::optional<std::string> decrypt(const Path &path,
                                     const Parameters &parameters);
  std::optional<std::string> rewrap(const Path &path,
                                    const Parameters &parameters);
  std::optional<std::string> generateDataKey(const Path &path,
                                             const Parameters &parameters);
  std::optional<std::string>
  generateWrappedDataKey(const Path &path, const Parameters &parameters);
  std::optional<std::string> generateRandomBytes(int num_bytes,
                                                 const Parameters &parameters);
  std::optional<std::string> hash(const Algorithm &algorithm,
                                  const Parameters &parameters);
  std::optional<std::string> hmac(const Path &key, const Algorithm &algorithm,
                                  const Parameters &Parameters);
  std::optional<std::string> sign(const Path &key, const Algorithm &algorithm,
                                  const Parameters &Parameters);
  std::optional<std::string> verify(const Path &key, const Algorithm &algorithm,
                                    const Parameters &Parameters);
  // Sign and verify without a hash algorithm in the path, for keys that
  // choose their own: ed25519, and the post-quantum ml-dsa, slh-dsa and
  // hybrid keys (Vault Enterprise).
  std::optional<std::string> sign(const Path &key,
                                  const Parameters &parameters);
  std::optional<std::string> verify(const Path &key,
                                    const Parameters &parameters);
  std::optional<std::string> backup(const Path &path);
  std::optional<std::string> restore(const Path &path,
                                     const Parameters &parameters);
  std::optional<std::string> trim(const Path &path,
                                  const Parameters &parameters);
  std::optional<std::string> configureCache(const Parameters &parameters);
  std::optional<std::string> readCacheConfiguration();

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class AppRole {
public:
  explicit AppRole(const Client &client)
      : client_(client), mount_(Path{"approle"}) {}
  explicit AppRole(const Client &client, Path mount)
      : client_(client), mount_(std::move(mount)) {}

  [[nodiscard]] std::optional<std::string> list() const;
  [[nodiscard]] std::optional<std::string>
  create(const Path &roleName, const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  update(const Path &roleName, const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string> read(const Path &roleName) const;
  [[nodiscard]] std::optional<std::string> del(const Path &roleName) const;
  [[nodiscard]] std::optional<std::string>
  getRoleId(const Path &roleName) const;
  [[nodiscard]] std::optional<std::string>
  updateRoleId(const Path &roleName, const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  getRoleProperty(const Path &roleName, const Path &propertyName) const;
  [[nodiscard]] std::optional<std::string>
  updateRoleProperty(const Path &roleName, const Path &propertyName,
                     const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  deleteRoleProperty(const Path &roleName, const Path &propertyName) const;
  [[nodiscard]] std::optional<std::string>
  generateSecretId(const Path &roleName, const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  listSecretAccessors(const Path &roleName) const;
  [[nodiscard]] std::optional<std::string>
  readSecretId(const Path &roleName, const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  destroySecretId(const Path &roleName, const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  readSecretIdAccessor(const Path &roleName,
                       const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  destroySecretIdAccessor(const Path &roleName,
                          const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  customSecretId(const Path &roleName, const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string> tidy(const Path &roleName) const;

private:
  [[nodiscard]] Url getUrl(const Path &path) const;

  const Client &client_;
  Path mount_;
};

class Sys {
public:
  explicit Sys(const Client &client) : client_(client) {}

  std::optional<std::string> leader();
  std::optional<std::string> health();
  std::optional<std::string> health(const Url &leader);
  std::optional<std::string> wrap(const Parameters &parameters, const TTL &ttl);
  std::optional<std::string> unwrap(const Token &token);
  std::optional<std::string> lookup(const Token &token);
  std::optional<std::string> rewrap(const Token &token);
  std::optional<std::string> auditHash(const Path &path,
                                       const Parameters &parameters);
  std::optional<std::string> capabilities(const Parameters &parameters);
  std::optional<std::string> capabilitiesAccessor(const Parameters &parameters);
  std::optional<std::string> capabilitiesSelf(const Parameters &parameters);
  std::optional<std::string> state();
  std::optional<std::string> hostInfo();
  std::optional<std::string> keyStatus();
  std::optional<std::string> metrics();
  std::optional<std::string> reloadPlugin(const Parameters &parameters);
  std::optional<std::string> remount(const Parameters &parameters);
  std::optional<std::string> rotate();
  std::optional<std::string> seal();
  std::optional<std::string> sealStatus();
  std::optional<std::string> stepDown();
  std::optional<std::string> unseal(const Parameters &parameters);
  std::optional<std::string> openApi();
  std::optional<std::string> haStatus();
  std::optional<std::string> versionHistory();
  std::optional<std::string> sealBackendStatus();
  std::optional<std::string> inFlightRequests();
  std::optional<std::string> experiments();
  std::optional<std::string> resultantAcl();
  std::optional<std::string> reload(const Path &subsystem);
  std::optional<std::string> reloadPlugin(const Path &type, const Path &name,
                                          const Parameters &parameters);
  std::optional<std::string> decodeToken(const Parameters &parameters);
  std::optional<std::string> readRotationConfiguration();
  std::optional<std::string> configureRotation(const Parameters &parameters);
  std::optional<std::string> rotationOrphans();
  std::optional<std::string> utilizationReport();
  std::optional<std::string> listWellKnown();
  std::optional<std::string> readWellKnown(const Path &label);
  std::optional<std::string> activationFlags();
  std::optional<std::string> activateFeature(const Path &feature);
  std::optional<std::string> readGroupPolicyApplication();
  std::optional<std::string>
  configureGroupPolicyApplication(const Parameters &parameters);
  std::optional<std::string> uiAuthenticatedMessages();
  std::optional<std::string> uiUnauthenticatedMessages();
  std::optional<std::string> uiFeatureFlags();
  std::optional<std::string> uiNamespaces();
  std::optional<std::string> uiDefaultAuthMethods();
  // Streams Vault's log to `callback` until it returns false. Query
  // parameters: log_level and log_format.
  bool monitor(const StreamCallback &callback);
  bool monitor(const Parameters &query, const StreamCallback &callback);

  class Auth {
  public:
    explicit Auth(const Client &client) : client_(client) {}

    [[nodiscard]] std::optional<std::string> list() const;
    std::optional<std::string> enable(const Path &path,
                                      const Parameters &parameters) const;
    std::optional<std::string> disable(const Path &path) const;
    [[nodiscard]] std::optional<std::string> readTuning(const Path &path) const;
    std::optional<std::string> tune(const Path &path,
                                    const Parameters &parameters) const;

  private:
    [[nodiscard]] Url getUrl(const Path &path) const;

    const Client &client_;
  };

  class Audit {
  public:
    explicit Audit(const Client &client) : client_(client) {}

    std::optional<std::string> read();
    std::optional<std::string> enable(const Path &path,
                                      const Parameters &parameters,
                                      const Parameters &options);
    std::optional<std::string> disable(const Path &path);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Auditing {
  public:
    explicit Auditing(const Client &client) : client_(client) {}

    std::optional<std::string> list();
    std::optional<std::string> read(const Path &path);
    std::optional<std::string> create(const Path &path,
                                      const Parameters &parameters);
    std::optional<std::string> update(const Path &path,
                                      const Parameters &parameters);
    std::optional<std::string> del(const Path &path);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class ControlGroup {
  public:
    explicit ControlGroup(const Client &client) : client_(client) {}

    std::optional<std::string> read();
    std::optional<std::string> configure(const Parameters &parameters);
    std::optional<std::string> del();
    std::optional<std::string> authorize(const Parameters &parameters);
    std::optional<std::string> request(const Parameters &parameters);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Cors {
  public:
    explicit Cors(const Client &client) : client_(client) {}

    std::optional<std::string> read();
    std::optional<std::string> configure(const Parameters &parameters);
    std::optional<std::string> del();

    [[deprecated("/sys/config/cors takes no path: use read()")]]
    std::optional<std::string> read(const Path &path);
    [[deprecated("/sys/config/cors takes no path: use configure(parameters)")]]
    std::optional<std::string> configure(const Path &path,
                                         const Parameters &parameters);
    [[deprecated("/sys/config/cors takes no path: use del()")]]
    std::optional<std::string> del(const Path &path);

  private:
    Url getUrl();

    const Client &client_;
  };

  class GenerateRoot {
  public:
    explicit GenerateRoot(const Client &client) : client_(client) {}

    std::optional<std::string> read();
    std::optional<std::string> start(const Parameters &parameters);
    std::optional<std::string> cancel();
    std::optional<std::string> update(const Parameters &parameters);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class UI {
  public:
    explicit UI(const Client &client) : client_(client) {}

    std::optional<std::string> list();
    std::optional<std::string> read(const Path &path);
    std::optional<std::string> read(const Path &path, const Parameters &query);
    std::optional<std::string> configure(const Path &path,
                                         const Parameters &parameters);
    std::optional<std::string> del(const Path &path);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Init {
  public:
    explicit Init(const Client &client) : client_(client) {}

    std::optional<std::string> read();
    std::optional<std::string> start(const Parameters &parameters);

  private:
    Url getUrl();

    const Client &client_;
  };

  class Counters {
  public:
    explicit Counters(const Client &client) : client_(client) {}

    std::optional<std::string> requests();
    std::optional<std::string> entities();
    std::optional<std::string> tokens();
    std::optional<std::string> activity();
    std::optional<std::string> activity(const Parameters &query);
    std::optional<std::string> activityMonthly();
    std::optional<std::string> activityCumulative(const Parameters &query);
    std::optional<std::string> exportActivity(const Parameters &query);
    std::optional<std::string> readConfiguration();
    std::optional<std::string> configure(const Parameters &parameters);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Leases {
  public:
    explicit Leases(const Client &client) : client_(client) {}

    std::optional<std::string> read(const Parameters &parameters);
    std::optional<std::string> list(const Path &path);
    std::optional<std::string> renew(const Parameters &parameters);
    std::optional<std::string> revoke(const Parameters &parameters);
    std::optional<std::string> revokeForce(const Path &path,
                                           const Parameters &parameters);
    std::optional<std::string> revokePrefix(const Path &path,
                                            const Parameters &parameters);
    std::optional<std::string> tidy(const Parameters &parameters);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class License {
  public:
    explicit License(const Client &client) : client_(client) {}

    std::optional<std::string> status();

    [[deprecated("Vault removed /sys/license in 1.11: use status()")]]
    std::optional<std::string> read();
    [[deprecated("Vault removed /sys/license in 1.11: licenses are autoloaded "
                 "from license_path or VAULT_LICENSE")]]
    std::optional<std::string> install(const Parameters &parameters);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Mounts {
  public:
    explicit Mounts(const Client &client) : client_(client) {}

    [[nodiscard]] std::optional<std::string> list() const;
    [[nodiscard]] std::optional<std::string> readUi() const;
    [[nodiscard]] std::optional<std::string> read() const;
    std::optional<std::string> enable(const SecretMount &path,
                                      const Parameters &parameters,
                                      const Parameters &options,
                                      const Parameters &config) const;
    std::optional<std::string> disable(const SecretMount &path) const;
    [[nodiscard]] std::optional<std::string>
    readConfiguration(const SecretMount &path) const;
    std::optional<std::string>
    tuneConfiguration(const SecretMount &path,
                      const Parameters &parameters) const;

  private:
    [[nodiscard]] Url getUrl(const Path &path) const;

    const Client &client_;
  };

  class Mfa {
    static std::optional<std::string> configure(const Client &client,
                                                const Url &url,
                                                const Parameters &parameters);
    static std::optional<std::string> read(const Client &client,
                                           const Url &url);
    static std::optional<std::string> del(const Client &client, const Url &url);
    static std::optional<std::string> del(const Client &client, const Url &url,
                                          const Parameters &parameters);
    static std::optional<std::string>
    patch(const Client &client, const Url &url, const Parameters &parameters);
    // POSTs `body` as it is, rather than as JSON: for binary uploads such as a
    // raft snapshot.
    static std::optional<std::string>
    postRaw(const Client &client, const Url &url, const std::string &body);

  public:
    class Duo {
    public:
      explicit Duo(const Client &client) : client_(client) {}

      std::optional<std::string> configure(const Path &path,
                                           const Parameters &parameters);
      std::optional<std::string> read(const Path &path);
      std::optional<std::string> del(const Path &path);
      [[deprecated("deleting an MFA method takes no body: use del(path)")]]
      std::optional<std::string> del(const Path &path,
                                     const Parameters &parameters);

    private:
      Url getUrl(const Path &path);

      const Client &client_;
    };

    class Okta {
    public:
      explicit Okta(const Client &client) : client_(client) {}

      std::optional<std::string> configure(const Path &path,
                                           const Parameters &parameters);
      std::optional<std::string> read(const Path &path);
      std::optional<std::string> del(const Path &path);
      [[deprecated("deleting an MFA method takes no body: use del(path)")]]
      std::optional<std::string> del(const Path &path,
                                     const Parameters &parameters);

    private:
      Url getUrl(const Path &path);

      const Client &client_;
    };

    class PingId {
    public:
      explicit PingId(const Client &client) : client_(client) {}

      std::optional<std::string> configure(const Path &path,
                                           const Parameters &parameters);
      std::optional<std::string> read(const Path &path);
      std::optional<std::string> del(const Path &path);
      [[deprecated("deleting an MFA method takes no body: use del(path)")]]
      std::optional<std::string> del(const Path &path,
                                     const Parameters &parameters);

    private:
      Url getUrl(const Path &path);

      const Client &client_;
    };

    class Totp {
    public:
      explicit Totp(const Client &client) : client_(client) {}

      std::optional<std::string> configure(const Path &path,
                                           const Parameters &parameters);
      std::optional<std::string> read(const Path &path);
      std::optional<std::string> del(const Path &path);
      [[deprecated("deleting an MFA method takes no body: use del(path)")]]
      std::optional<std::string> del(const Path &path,
                                     const Parameters &parameters);
      std::optional<std::string> generate(const Path &path);
      std::optional<std::string> adminGenerate(const Path &path,
                                               const Parameters &parameters);
      std::optional<std::string> adminDestroy(const Path &path,
                                              const Parameters &parameters);

    private:
      Url getUrl(const Path &path);

      const Client &client_;
    };
  };

  class Namespaces {
  public:
    explicit Namespaces(const Client &client) : client_(client) {}

    std::optional<std::string> list();
    std::optional<std::string> read(const Path &path);
    std::optional<std::string> create(const Path &path,
                                      const Parameters &parameters);
    std::optional<std::string> del(const Path &path);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Plugins {
  public:
    explicit Plugins(const Client &client) : client_(client) {}

    std::optional<std::string> list();
    std::optional<std::string> list(const Path &path);
    std::optional<std::string> reg(const Path &type, const Path &name,
                                   const Parameters &parameters);
    std::optional<std::string> read(const Path &type, const Path &name);
    // `query` takes the version, for a plugin registered with one.
    std::optional<std::string> read(const Path &type, const Path &name,
                                    const Parameters &query);
    std::optional<std::string> del(const Path &type, const Path &name);
    std::optional<std::string> del(const Path &type, const Path &name,
                                   const Parameters &query);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class PluginPins {
  public:
    explicit PluginPins(const Client &client) : client_(client) {}

    std::optional<std::string> list();
    std::optional<std::string> read(const Path &type, const Path &name);
    std::optional<std::string> create(const Path &type, const Path &name,
                                      const Parameters &parameters);
    std::optional<std::string> update(const Path &type, const Path &name,
                                      const Parameters &parameters);
    std::optional<std::string> del(const Path &type, const Path &name);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Policy {
  public:
    explicit Policy(const Client &client) : client_(client) {}

    [[nodiscard]] std::optional<std::string> list() const;
    [[nodiscard]] std::optional<std::string> read(const Path &path) const;
    [[nodiscard]] std::optional<std::string>
    create(const Path &path, const Parameters &parameters) const;
    [[nodiscard]] std::optional<std::string>
    update(const Path &path, const Parameters &parameters) const;
    [[nodiscard]] std::optional<std::string> del(const Path &path) const;

  private:
    [[nodiscard]] Url getUrl(const Path &path) const;

    const Client &client_;
  };

  class Policies {
  public:
    static std::optional<std::string> list(const Client &client,
                                           const Url &url);
    static std::optional<std::string> read(const Client &client,
                                           const Url &url);
    static std::optional<std::string>
    create(const Client &client, const Url &url, const Parameters &parameters);
    static std::optional<std::string>
    update(const Client &client, const Url &url, const Parameters &parameters);
    static std::optional<std::string> del(const Client &client, const Url &url);
    static std::optional<std::string> del(const Client &client, const Url &url,
                                          const Parameters &parameters);
    static std::optional<std::string>
    patch(const Client &client, const Url &url, const Parameters &parameters);
    // POSTs `body` as it is, rather than as JSON: for binary uploads such as a
    // raft snapshot.
    static std::optional<std::string>
    postRaw(const Client &client, const Url &url, const std::string &body);

    class ACL {
    public:
      explicit ACL(const Client &client) : client_(client) {}

      std::optional<std::string> list();
      std::optional<std::string> read(const Path &path);
      std::optional<std::string> create(const Path &path,
                                        const Parameters &parameters);
      std::optional<std::string> update(const Path &path,
                                        const Parameters &parameters);
      std::optional<std::string> del(const Path &path);

    private:
      Url getUrl(const Path &path);

      const Client &client_;
    };

    class RGP {
    public:
      explicit RGP(const Client &client) : client_(client) {}

      std::optional<std::string> list();
      std::optional<std::string> read(const Path &path);
      std::optional<std::string> create(const Path &path,
                                        const Parameters &parameters);
      std::optional<std::string> update(const Path &path,
                                        const Parameters &parameters);
      std::optional<std::string> del(const Path &path);

    private:
      Url getUrl(const Path &path);

      const Client &client_;
    };

    class EGP {
    public:
      explicit EGP(const Client &client) : client_(client) {}

      std::optional<std::string> list();
      std::optional<std::string> read(const Path &path);
      std::optional<std::string> create(const Path &path,
                                        const Parameters &parameters);
      std::optional<std::string> update(const Path &path,
                                        const Parameters &parameters);
      std::optional<std::string> del(const Path &path);

    private:
      Url getUrl(const Path &path);

      const Client &client_;
    };

    class Password {
    public:
      explicit Password(const Client &client) : client_(client) {}

      std::optional<std::string> list();
      std::optional<std::string> read(const Path &path);
      std::optional<std::string> create(const Path &path,
                                        const Parameters &parameters);
      std::optional<std::string> update(const Path &path,
                                        const Parameters &parameters);
      std::optional<std::string> del(const Path &path);
      std::optional<std::string> generate(const Path &path);

    private:
      Url getUrl(const Path &path);

      const Client &client_;
    };

    class Rotation {
    public:
      explicit Rotation(const Client &client) : client_(client) {}

      std::optional<std::string> read(const Path &path);
      std::optional<std::string> create(const Path &path,
                                        const Parameters &parameters);
      std::optional<std::string> update(const Path &path,
                                        const Parameters &parameters);
      std::optional<std::string> del(const Path &path);

    private:
      Url getUrl(const Path &path);

      const Client &client_;
    };
  };

  class Pprof {
  public:
    explicit Pprof(const Client &client) : client_(client) {}

    std::optional<std::string> index();
    std::optional<std::string> cmdline();
    std::optional<std::string> goroutine();
    std::optional<std::string> heap();
    std::optional<std::string> profile();
    std::optional<std::string> symbol();
    std::optional<std::string> trace();

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Raw {
  public:
    explicit Raw(const Client &client) : client_(client) {}

    std::optional<std::string> list(const Path &path);
    std::optional<std::string> read(const Path &path);
    std::optional<std::string> create(const Path &path,
                                      const Parameters &parameters);
    std::optional<std::string> update(const Path &path,
                                      const Parameters &parameters);
    std::optional<std::string> del(const Path &path);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Sealwrap {
  public:
    explicit Sealwrap(const Client &client) : client_(client) {}

    std::optional<std::string> read();
    std::optional<std::string> start();

  private:
    Url getUrl();

    const Client &client_;
  };

  class Tools {
  public:
    explicit Tools(const Client &client) : client_(client) {}

    std::optional<std::string> random(const Path &path,
                                      const Parameters &parameters);
    std::optional<std::string> hash(const Algorithm &algorithm,
                                    const Parameters &parameters);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Rekey {
  public:
    explicit Rekey(const Client &client) : client_(client) {}

    std::optional<std::string> read();
    std::optional<std::string> start(const Parameters &parameters);
    std::optional<std::string> cancel(const Parameters &parameters);
    std::optional<std::string> update(const Parameters &parameters);
    std::optional<std::string> readBackup();
    std::optional<std::string> deleteBackup();
    std::optional<std::string> readVerification();
    std::optional<std::string> verify(const Parameters &parameters);
    std::optional<std::string> cancelVerification();

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class RekeyRecoveryKey {
  public:
    explicit RekeyRecoveryKey(const Client &client) : client_(client) {}

    std::optional<std::string> read();
    std::optional<std::string> start(const Parameters &parameters);
    std::optional<std::string> cancel(const Parameters &parameters);
    std::optional<std::string> update(const Parameters &parameters);
    std::optional<std::string> readBackup();
    std::optional<std::string> deleteBackup();
    std::optional<std::string> readVerification();
    std::optional<std::string> verify(const Parameters &parameters);
    std::optional<std::string> cancelVerification();

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  // /sys/storage/raft, including autopilot and automated snapshots.
  class Raft {
  public:
    explicit Raft(const Client &client) : client_(client) {}

    std::optional<std::string> join(const Parameters &parameters);
    std::optional<std::string> configuration();
    std::optional<std::string> removePeer(const Parameters &parameters);
    std::optional<std::string> bootstrap();
    // The snapshot is binary data, returned and taken as it is.
    std::optional<std::string> snapshot();
    std::optional<std::string> restoreSnapshot(const std::string &snapshot);
    std::optional<std::string>
    forceRestoreSnapshot(const std::string &snapshot);

    std::optional<std::string> autopilotState();
    std::optional<std::string> readAutopilotConfiguration();
    std::optional<std::string> configureAutopilot(const Parameters &parameters);

    std::optional<std::string> listAutoSnapshotConfigurations();
    std::optional<std::string> readAutoSnapshotConfiguration(const Path &name);
    std::optional<std::string>
    configureAutoSnapshot(const Path &name, const Parameters &parameters);
    std::optional<std::string>
    deleteAutoSnapshotConfiguration(const Path &name);
    std::optional<std::string> autoSnapshotStatus(const Path &name);
    std::optional<std::string> loadAutoSnapshot(const Path &name,
                                                const Parameters &parameters);

    // Loaded snapshots (/sys/storage/raft/snapshot-load), which can be read
    // from without restoring them. The snapshot is binary data.
    std::optional<std::string> loadSnapshot(const std::string &snapshot);
    std::optional<std::string> listLoadedSnapshots();
    std::optional<std::string> readLoadedSnapshot(const Path &id);
    std::optional<std::string> unloadSnapshot(const Path &id);
    std::optional<std::string> unloadSnapshot(const Path &id,
                                              const Parameters &query);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Replication {
  public:
    explicit Replication(const Client &client) : client_(client) {}

    std::optional<std::string> status();
    std::optional<std::string> recover();
    std::optional<std::string> reindex(const Parameters &parameters);
    std::optional<std::string> merkleCheck();

    class Dr {
    public:
      explicit Dr(const Client &client) : client_(client) {}

      std::optional<std::string> status();
      std::optional<std::string> enablePrimary(const Parameters &parameters);
      std::optional<std::string> demotePrimary();
      std::optional<std::string> disablePrimary();
      std::optional<std::string>
      generateSecondaryToken(const Parameters &parameters);
      std::optional<std::string> revokeSecondary(const Parameters &parameters);
      std::optional<std::string> generatePublicKey();
      std::optional<std::string> enableSecondary(const Parameters &parameters);
      std::optional<std::string> promoteSecondary(const Parameters &parameters);
      std::optional<std::string> disableSecondary(const Parameters &parameters);
      std::optional<std::string> updatePrimary(const Parameters &parameters);

      std::optional<std::string> readOperationTokenAttempt();
      std::optional<std::string>
      startOperationTokenAttempt(const Parameters &parameters);
      std::optional<std::string> cancelOperationTokenAttempt();
      std::optional<std::string>
      updateOperationToken(const Parameters &parameters);
      std::optional<std::string>
      deleteOperationToken(const Parameters &parameters);
      std::optional<std::string> reindexSecondary(const Parameters &parameters);
      std::optional<std::string>
      merkleCheckSecondary(const Parameters &parameters);

    private:
      Url getUrl(const Path &path);

      const Client &client_;
    };

    class Performance {
    public:
      explicit Performance(const Client &client) : client_(client) {}

      std::optional<std::string> status();
      std::optional<std::string> enablePrimary(const Parameters &parameters);
      std::optional<std::string> demotePrimary();
      std::optional<std::string> disablePrimary();
      std::optional<std::string>
      generateSecondaryToken(const Parameters &parameters);
      std::optional<std::string> revokeSecondary(const Parameters &parameters);
      std::optional<std::string>
      createPathsFilter(const Path &id, const Parameters &parameters);
      std::optional<std::string> readPathsFilter(const Path &id);
      std::optional<std::string> deletePathsFilter(const Path &id);
      std::optional<std::string> readPrimaryDynamicFilter(const Path &id);
      std::optional<std::string> readSecondaryDynamicFilter(const Path &id);
      std::optional<std::string> generatePublicKey();
      std::optional<std::string> enableSecondary(const Parameters &parameters);
      std::optional<std::string> promoteSecondary(const Parameters &parameters);
      std::optional<std::string> disableSecondary();
      std::optional<std::string> updatePrimary(const Parameters &parameters);

    private:
      Url getUrl(const Path &path);

      const Client &client_;
    };

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Quotas {
  public:
    explicit Quotas(const Client &client) : client_(client) {}

    std::optional<std::string> readConfiguration();
    std::optional<std::string> configure(const Parameters &parameters);

    std::optional<std::string> listRateLimits();
    std::optional<std::string> readRateLimit(const Path &name);
    std::optional<std::string> createRateLimit(const Path &name,
                                               const Parameters &parameters);
    std::optional<std::string> updateRateLimit(const Path &name,
                                               const Parameters &parameters);
    std::optional<std::string> deleteRateLimit(const Path &name);

    std::optional<std::string> listLeaseCounts();
    std::optional<std::string> readLeaseCount(const Path &name);
    std::optional<std::string> createLeaseCount(const Path &name,
                                                const Parameters &parameters);
    std::optional<std::string> updateLeaseCount(const Path &name,
                                                const Parameters &parameters);
    std::optional<std::string> deleteLeaseCount(const Path &name);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Loggers {
  public:
    explicit Loggers(const Client &client) : client_(client) {}

    std::optional<std::string> read();
    std::optional<std::string> read(const Path &name);
    std::optional<std::string> update(const Parameters &parameters);
    std::optional<std::string> update(const Path &name,
                                      const Parameters &parameters);
    std::optional<std::string> revert();
    std::optional<std::string> revert(const Path &name);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class LockedUsers {
  public:
    explicit LockedUsers(const Client &client) : client_(client) {}

    std::optional<std::string> read();
    std::optional<std::string> read(const Parameters &query);
    std::optional<std::string> unlock(const Path &mountAccessor,
                                      const Path &aliasIdentifier);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class PluginRuntimes {
  public:
    explicit PluginRuntimes(const Client &client) : client_(client) {}

    std::optional<std::string> list(const Path &type);
    std::optional<std::string> reg(const Path &type, const Path &name,
                                   const Parameters &parameters);
    std::optional<std::string> read(const Path &type, const Path &name);
    std::optional<std::string> del(const Path &type, const Path &name);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class ManagedKeys {
  public:
    explicit ManagedKeys(const Client &client) : client_(client) {}

    std::optional<std::string> list(const Path &type);
    std::optional<std::string> read(const Path &type, const Path &name);
    std::optional<std::string> create(const Path &type, const Path &name,
                                      const Parameters &parameters);
    std::optional<std::string> update(const Path &type, const Path &name,
                                      const Parameters &parameters);
    std::optional<std::string> del(const Path &type, const Path &name);
    std::optional<std::string> testSign(const Path &type, const Path &name,
                                        const Parameters &parameters);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class GenerateRecoveryToken {
  public:
    explicit GenerateRecoveryToken(const Client &client) : client_(client) {}

    std::optional<std::string> read();
    std::optional<std::string> start(const Parameters &parameters);
    std::optional<std::string> cancel();
    std::optional<std::string> update(const Parameters &parameters);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  // UI custom messages (/sys/config/ui/custom-messages).
  class CustomMessages {
  public:
    explicit CustomMessages(const Client &client) : client_(client) {}

    std::optional<std::string> list();
    std::optional<std::string> list(const Parameters &query);
    std::optional<std::string> create(const Parameters &parameters);
    std::optional<std::string> read(const Path &id);
    std::optional<std::string> update(const Path &id,
                                      const Parameters &parameters);
    std::optional<std::string> del(const Path &id);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  // UI login default auth methods (/sys/config/ui/login/default-auth).
  class DefaultAuth {
  public:
    explicit DefaultAuth(const Client &client) : client_(client) {}

    std::optional<std::string> list();
    std::optional<std::string> read(const Path &name);
    std::optional<std::string> create(const Path &name,
                                      const Parameters &parameters);
    std::optional<std::string> update(const Path &name,
                                      const Parameters &parameters);
    std::optional<std::string> del(const Path &name);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  // OAuth resource server profiles (/sys/config/oauth-resource-server) and
  // their discovery endpoints (/sys/oauth-resource-server).
  class OAuthResourceServer {
  public:
    explicit OAuthResourceServer(const Client &client) : client_(client) {}

    std::optional<std::string> list();
    std::optional<std::string> read(const Path &name);
    std::optional<std::string> readById(const Path &configId);
    std::optional<std::string> create(const Path &name,
                                      const Parameters &parameters);
    std::optional<std::string> update(const Path &name,
                                      const Parameters &parameters);
    std::optional<std::string> del(const Path &name);

    std::optional<std::string> listAuthorizationDetailsTypes();
    std::optional<std::string> readAuthorizationDetailsTypes();
    std::optional<std::string> readAuthorizationDetailsType(const Path &type);
    std::optional<std::string>
    readAuthorizationDetailsTypeSchema(const Path &type);
    std::optional<std::string> readProtectedResourceMetadata();

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  // Secrets sync (/sys/sync).
  class Sync {
  public:
    explicit Sync(const Client &client) : client_(client) {}

    std::optional<std::string> configure(const Parameters &parameters);

    std::optional<std::string> listDestinations();
    std::optional<std::string> listDestinations(const Path &type);
    std::optional<std::string> readDestination(const Path &type,
                                               const Path &name);
    std::optional<std::string> createDestination(const Path &type,
                                                 const Path &name,
                                                 const Parameters &parameters);
    std::optional<std::string> deleteDestination(const Path &type,
                                                 const Path &name);
    std::optional<std::string> deleteDestination(const Path &type,
                                                 const Path &name,
                                                 const Parameters &query);

    std::optional<std::string> readDestinationAssociations(const Path &type,
                                                           const Path &name);
    std::optional<std::string> setAssociation(const Path &type,
                                              const Path &name,
                                              const Parameters &parameters);
    std::optional<std::string> removeAssociation(const Path &type,
                                                 const Path &name,
                                                 const Parameters &parameters);
    std::optional<std::string> listAssociations();
    std::optional<std::string> readAssociations(const Path &mount,
                                                const Path &secretName);
    std::optional<std::string>
    readAssociatedDestinations(const Parameters &query);

    std::optional<std::string> createGithubApp(const Path &name,
                                               const Parameters &parameters);
    std::optional<std::string> readGithubApp(const Path &name);
    std::optional<std::string> deleteGithubApp(const Path &name);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Totp {
public:
  explicit Totp(const Client &client) : client_(client) {}

  std::optional<std::string> create(const Path &path,
                                    const Parameters &parameters);
  std::optional<std::string> read(const Path &path);
  std::optional<std::string> list();
  std::optional<std::string> del(const Path &path);
  std::optional<std::string> generate(const Path &path);
  std::optional<std::string> validate(const Path &path,
                                      const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Cubbyhole {
public:
  explicit Cubbyhole(const Client &client) : client_(client) {}

  std::optional<std::string> create(const Path &path,
                                    const Parameters &parameters);
  std::optional<std::string> read(const Path &path);
  std::optional<std::string> list(const Path &path);
  std::optional<std::string> del(const Path &path);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Pki {
public:
  explicit Pki(const Client &client)
      : client_(client), secretMount_(SecretMount{"pki"}) {}
  explicit Pki(const Client &client, SecretMount secretMount)
      : client_(client), secretMount_(std::move(secretMount)) {}

  [[nodiscard]] std::optional<std::string> readCACertificate() const;
  [[nodiscard]] std::optional<std::string> readCACertificateChain() const;
  [[nodiscard]] std::optional<std::string>
  generateRoot(const RootCertificateType &rootCertificateType,
               const Parameters &parameters) const;
  std::optional<std::string> deleteRoot() const;
  std::optional<std::string> setUrls(const Parameters &parameters) const;
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters) const;
  std::optional<std::string> updateRole(const Path &path,
                                        const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string> readRole(const Path &path) const;
  [[nodiscard]] std::optional<std::string> listRoles() const;
  std::optional<std::string> deleteRole(const Path &path) const;
  [[nodiscard]] std::optional<std::string>
  issue(const Path &path, const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string> listCertificates() const;
  [[nodiscard]] std::optional<std::string>
  readCertificate(const Path &path) const;
  std::optional<std::string> configureCA(const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string> readCrlConfiguration() const;
  std::optional<std::string>
  setCrlConfiguration(const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string> readURLs() const;
  [[nodiscard]] std::optional<std::string> readCRL() const;
  [[nodiscard]] std::optional<std::string> rotateCrl() const;
  [[nodiscard]] std::optional<std::string>
  generateIntermediate(const KeyType &keyType,
                       const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  signIntermediate(const Parameters &parameters) const;
  std::optional<std::string>
  setSignedIntermediate(const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  signSelfIssued(const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  sign(const Path &path, const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  signVerbatim(const Path &path, const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  generateCertificate(const Path &path, const Parameters &parameters) const;
  std::optional<std::string> tidy(const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  revokeCertificate(const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string> listRevoked() const;

private:
  [[nodiscard]] Url getUrl(const Path &path) const;

  const Client &client_;
  const SecretMount secretMount_;
};

class RabbitMq {
public:
  explicit RabbitMq(const Client &client) : client_(client) {}

  std::optional<std::string> configureConnection(const Parameters &parameters);
  std::optional<std::string> configureLease(const Parameters &parameters);
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> readRole(const Path &path);
  std::optional<std::string> deleteRole(const Path &path);
  std::optional<std::string> generateCredentials(const Path &path);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Database {
public:
  explicit Database(const Client &client) : client_(client) {}

  std::optional<std::string> configureConnection(const Path &path,
                                                 const Parameters &parameters);
  std::optional<std::string> readConnection(const Path &path);
  std::optional<std::string> listConnections();
  std::optional<std::string> deleteConnection(const Path &path);
  std::optional<std::string> resetConnection(const Path &path);
  std::optional<std::string> rotateRootCredentials(const Path &path);
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> readRole(const Path &path);
  std::optional<std::string> listRoles();
  std::optional<std::string> deleteRole(const Path &path);
  std::optional<std::string> generateCredentials(const Path &path);
  std::optional<std::string> createStaticRole(const Path &path,
                                              const Parameters &parameters);
  std::optional<std::string> readStaticRole(const Path &path);
  std::optional<std::string> listStaticRoles();
  std::optional<std::string> deleteStaticRole(const Path &path);
  std::optional<std::string> getStaticCredentials(const Path &path);
  std::optional<std::string> rotateStaticCredentials(const Path &path);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class SSH {
public:
  explicit SSH(const Client &client) : client_(client) {}

  std::optional<std::string> createKey(const Path &path,
                                       const Parameters &parameters);
  std::optional<std::string> updateKey(const Path &path,
                                       const Parameters &parameters);
  std::optional<std::string> deleteKey(const Path &path);
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> readRole(const Path &path);
  std::optional<std::string> listRoles();
  std::optional<std::string> deleteRole(const Path &path);
  std::optional<std::string> listZeroAddressRoles();
  std::optional<std::string>
  configureZeroAddressRoles(const Parameters &parameters);
  std::optional<std::string> deleteZeroAddressRole();
  std::optional<std::string> generateCredentials(const Path &path,
                                                 const Parameters &parameters);
  std::optional<std::string> listRolesByIp(const Parameters &parameters);
  std::optional<std::string> verifyOtp(const Parameters &parameters);
  std::optional<std::string> configureCA(const Parameters &parameters);
  std::optional<std::string> deleteCA();
  std::optional<std::string> readPublicKey();
  std::optional<std::string> signKey(const Path &path,
                                     const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class ActiveDirectory {
public:
  explicit ActiveDirectory(const Client &client) : client_(client) {}

  std::optional<std::string> createConfig(const Parameters &parameters);
  std::optional<std::string> readConfig();
  std::optional<std::string> deleteConfig();
  std::optional<std::string> readRoles();
  std::optional<std::string> readRole(const Path &path);
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> deleteRole(const Path &path);
  std::optional<std::string> readCredentials(const Path &path);
  std::optional<std::string> readServiceAccounts();
  std::optional<std::string> readServiceAccount(const Path &path);
  std::optional<std::string> createServiceAccount(const Path &path,
                                                  const Parameters &parameters);
  std::optional<std::string> deleteServiceAccount(const Path &path);
  std::optional<std::string> checkout(const Path &path,
                                      const Parameters &parameters);
  std::optional<std::string> checkin(const Path &path,
                                     const Parameters &parameters);
  std::optional<std::string> manageCheckin(const Path &path,
                                           const Parameters &parameters);
  std::optional<std::string> status(const Path &path);
  std::optional<std::string> rotateRootCredentials();

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class AliCloud {
public:
  class Auth {
  public:
    explicit Auth(const Client &client) : client_(client) {}

    std::optional<std::string> createRole(const Path &path,
                                          const Parameters &parameters);
    std::optional<std::string> readRole(const Path &path);
    std::optional<std::string> listRoles();
    std::optional<std::string> deleteRole(const Path &path);
    std::optional<std::string> login(const Parameters &parameters);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Secrets {
  public:
    explicit Secrets(const Client &client) : client_(client) {}

    std::optional<std::string> readConfig();
    std::optional<std::string> createConfig(const Parameters &parameters);
    std::optional<std::string> listRoles();
    std::optional<std::string> readRole(const Path &path);
    std::optional<std::string> createRole(const Path &path,
                                          const Parameters &parameters);
    std::optional<std::string> deleteRole(const Path &path);
    std::optional<std::string> generateCredentials(const Path &path);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };
};

class AWS {
public:
  class Auth {
  public:
    explicit Auth(const Client &client) : client_(client) {}

    std::optional<std::string> configure(const Parameters &parameters);
    std::optional<std::string> readConfig();
    std::optional<std::string> deleteConfig();
    std::optional<std::string> rotateRoot();
    std::optional<std::string> configureIdentity(const Parameters &parameters);
    std::optional<std::string> readIdentityConfiguration();
    std::optional<std::string>
    createCertificateConfiguration(const Path &path,
                                   const Parameters &parameters);
    std::optional<std::string> readCertificateConfiguration(const Path &path);
    std::optional<std::string> deleteCertificateConfiguration(const Path &path);
    std::optional<std::string> listCertificateConfigurations();
    std::optional<std::string> createSTSRole(const Path &path,
                                             const Parameters &parameters);
    std::optional<std::string> readSTSRole(const Path &path);
    std::optional<std::string> listSTSRoles();
    std::optional<std::string> deleteSTSRole(const Path &path);
    std::optional<std::string>
    configureIdentityWhitelistTidy(const Parameters &parameters);
    std::optional<std::string> readIdentityWhitelistTidy();
    std::optional<std::string> deleteIdentityWhitelistTidy();
    std::optional<std::string>
    configureRoleTagBlacklistTidy(const Parameters &parameters);
    std::optional<std::string> readRoleTagBlacklistTidy();
    std::optional<std::string> deleteRoleTagBlacklistTidy();
    std::optional<std::string> crateRole(const Path &path,
                                         const Parameters &parameters);
    std::optional<std::string> readRole(const Path &path);
    std::optional<std::string> listRoles();
    std::optional<std::string> deleteRole(const Path &path);
    std::optional<std::string> createRoleTags(const Path &path,
                                              const Parameters &parameters);
    std::optional<std::string> login(const Parameters &parameters);
    std::optional<std::string> blacklistRoleTag(const Path &path,
                                                const Parameters &parameters);
    std::optional<std::string> readRoleTagBlacklist(const Path &path);
    std::optional<std::string> listBlacklistTags();
    std::optional<std::string> deleteBlacklistTags(const Path &path);
    std::optional<std::string> tidyBlacklistTags(const Parameters &parameters);
    std::optional<std::string> readIdentityWhitelist(const Path &path);
    std::optional<std::string> listIdentityWhitelist();
    std::optional<std::string> deleteIdentityWhitelist(const Path &path);
    std::optional<std::string>
    tidyIdentityWhitelist(const Parameters &parameters);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Secrets {
  public:
    explicit Secrets(const Client &client) : client_(client) {}

    std::optional<std::string> configureRoot(const Parameters &parameters);
    std::optional<std::string> readRoot();
    std::optional<std::string> rotateRoot();
    std::optional<std::string> configureLease(const Parameters &parameters);
    std::optional<std::string> readLease();
    std::optional<std::string> createRole(const Path &path,
                                          const Parameters &parameters);
    std::optional<std::string> updateRole(const Path &path,
                                          const Parameters &parameters);
    std::optional<std::string> readRole(const Path &path);
    std::optional<std::string> listRoles();
    std::optional<std::string> deleteRole(const Path &path);
    std::optional<std::string> generateCredentials(const Path &path);
    std::optional<std::string> generateStsCredentials(const Path &path);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };
};

class Azure {
public:
  class Auth {
  public:
    explicit Auth(const Client &client) : client_(client) {}

    std::optional<std::string> configure(const Parameters &parameters);
    std::optional<std::string> readConfig();
    std::optional<std::string> deleteConfig();
    std::optional<std::string> createRole(const Path &path,
                                          const Parameters &parameters);
    std::optional<std::string> readRole(const Path &path);
    std::optional<std::string> listRoles();
    std::optional<std::string> deleteRole(const Path &path);
    std::optional<std::string> login(const Parameters &parameters);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Secrets {
  public:
    explicit Secrets(const Client &client) : client_(client) {}

    std::optional<std::string> configure(const Parameters &parameters);
    std::optional<std::string> readConfiguration();
    std::optional<std::string> deleteConfiguration();
    std::optional<std::string> createRole(const Path &path,
                                          const Parameters &parameters);
    std::optional<std::string> updateRole(const Path &path,
                                          const Parameters &parameters);
    std::optional<std::string> listRoles();
    std::optional<std::string> generateCredentials(const Path &path);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };
};

class Consul {
public:
  explicit Consul(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> updateRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> readRole(const Path &path);
  std::optional<std::string> listRoles();
  std::optional<std::string> deleteRole(const Path &path);
  std::optional<std::string> generateCredential(const Path &path);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class GoogleCloud {
public:
  class Auth {
  public:
    explicit Auth(const Client &client) : client_(client) {}

    std::optional<std::string> configure(const Parameters &parameters);
    std::optional<std::string> readConfig();
    std::optional<std::string> createRole(const Path &path,
                                          const Parameters &parameters);
    std::optional<std::string>
    editIAMServiceAccount(const Path &path, const Parameters &parameters);
    std::optional<std::string> editGCERolesLabel(const Path &path,
                                                 const Parameters &parameters);
    std::optional<std::string> readRole(const Path &path);
    std::optional<std::string> listRoles();
    std::optional<std::string> deleteRole(const Path &path);
    std::optional<std::string> login(const Parameters &parameters);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };

  class Secrets {
  public:
    explicit Secrets(const Client &client) : client_(client) {}

    std::optional<std::string> configure(const Parameters &parameters);
    std::optional<std::string> rotateRoot();
    std::optional<std::string> readConfig();
    std::optional<std::string> createRoleset(const Path &path,
                                             const Parameters &parameters);
    std::optional<std::string> updateRoleset(const Path &path,
                                             const Parameters &parameters);
    std::optional<std::string> rotateRolesetAccount(const Path &path);
    std::optional<std::string> rotateRolesetAccountKey(const Path &path);
    std::optional<std::string> readRoleset(const Path &path);
    std::optional<std::string> listRolesets();
    std::optional<std::string> deleteRoleset(const Path &path);
    std::optional<std::string> generateSecretToken(const Path &path);
    std::optional<std::string> generateSecretKey(const Path &path);

  private:
    Url getUrl(const Path &path);

    const Client &client_;
  };
};

class GoogleCloudKms {
public:
  explicit GoogleCloudKms(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> readConfiguration();
  std::optional<std::string> deleteConfiguration();
  std::optional<std::string> decrypt(const Path &path,
                                     const Parameters &parameters);
  std::optional<std::string> encrypt(const Path &path,
                                     const Parameters &parameters);
  std::optional<std::string> reencrypt(const Path &path,
                                       const Parameters &parameters);
  std::optional<std::string> sign(const Path &path,
                                  const Parameters &parameters);
  std::optional<std::string> verify(const Path &path,
                                    const Parameters &parameters);
  std::optional<std::string> listKeys();
  std::optional<std::string> createKey(const Path &path,
                                       const Parameters &parameters);
  std::optional<std::string> updateKey(const Path &path,
                                       const Parameters &parameters);
  std::optional<std::string> deleteKey(const Path &path);
  std::optional<std::string> readKey(const Path &path);
  std::optional<std::string> readKeyConfiguration(const Path &path);
  std::optional<std::string>
  updateKeyConfiguration(const Path &path, const Parameters &parameters);
  std::optional<std::string> deregisterKey(const Path &path);
  std::optional<std::string> registerKey(const Path &path,
                                         const Parameters &parameters);
  std::optional<std::string> rotateKey(const Path &path);
  std::optional<std::string> trimKeyVersions(const Path &path);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Kmip {
public:
  explicit Kmip(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> readConfig();
  std::optional<std::string> readCa();
  std::optional<std::string> writeScope(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> listScopes();
  std::optional<std::string> deleteScope(const Path &path);
  std::optional<std::string> writeRole(const Path &scope, const Path &role,
                                       const Parameters &parameters);
  std::optional<std::string> readRole(const Path &scope, const Path &role);
  std::optional<std::string> listRoles(const Path &path);
  std::optional<std::string> deleteRole(const Path &scope, const Path &role);
  std::optional<std::string> generateCredential(const Path &scope,
                                                const Path &role,
                                                const Parameters &parameters);
  std::optional<std::string> signCsr(const Path &scope, const Path &role,
                                     const Parameters &parameters);
  std::optional<std::string> lookupCredential(const Path &scope,
                                              const Path &role);
  std::optional<std::string> listCredentialSerialNumbers(const Path &scope,
                                                         const Path &role);
  std::optional<std::string> revokeCredential(const Path &scope,
                                              const Path &role,
                                              const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class MongoDBAtlas {
public:
  explicit MongoDBAtlas(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> updateRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> readRole(const Path &path);
  std::optional<std::string> listRoles();
  std::optional<std::string> deleteRole(const Path &path);
  std::optional<std::string> readCredential(const Path &path);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Nomad {
public:
  explicit Nomad(const Client &client) : client_(client) {}

  std::optional<std::string> configureAccess(const Parameters &parameters);
  std::optional<std::string> readAccessConfiguration();
  std::optional<std::string> configureLease(const Parameters &parameters);
  std::optional<std::string> readLeaseConfiguration();
  std::optional<std::string> deleteLeaseConfiguration();
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> updateRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> readRole(const Path &path);
  std::optional<std::string> listRoles();
  std::optional<std::string> deleteRole(const Path &path);
  std::optional<std::string> generateCredential(const Path &path);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class OpenLDAP {
public:
  explicit OpenLDAP(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> readConfiguration();
  std::optional<std::string> deleteConfiguration();
  std::optional<std::string> listStaticRoles();
  std::optional<std::string> readStaticRole(const Path &path);
  std::optional<std::string> createStaticRole(const Path &path,
                                              const Parameters &parameters);
  std::optional<std::string> deleteStaticRole(const Path &path);
  std::optional<std::string> getStaticRolePassword(const Path &path);
  std::optional<std::string> rotateStaticRolePassword(const Path &path);
  std::optional<std::string> rotateRootPassword();

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Transform {
public:
  explicit Transform(const Client &client) : client_(client) {}

  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> updateRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> readRole(const Path &path);
  std::optional<std::string> listRoles();
  std::optional<std::string> deleteRole(const Path &path);
  std::optional<std::string> createTransformation(const Path &path,
                                                  const Parameters &parameters);
  std::optional<std::string> updateTransformation(const Path &path,
                                                  const Parameters &parameters);
  std::optional<std::string>
  createFPETransformation(const Path &path, const Parameters &parameters);
  std::optional<std::string>
  updateFPETransformation(const Path &path, const Parameters &parameters);
  std::optional<std::string>
  createMaskingTransformation(const Path &path, const Parameters &parameters);
  std::optional<std::string>
  updateMaskingTransformation(const Path &path, const Parameters &parameters);
  std::optional<std::string>
  createTokenizationTransformation(const Path &path,
                                   const Parameters &parameters);
  std::optional<std::string>
  updateTokenizationTransformation(const Path &path,
                                   const Parameters &parameters);
  std::optional<std::string> readTransformation(const Path &path);
  std::optional<std::string> listTransformations();
  std::optional<std::string> deleteTransformation(const Path &path);
  std::optional<std::string> createTemplate(const Path &path,
                                            const Parameters &parameters);
  std::optional<std::string> updateTemplate(const Path &path,
                                            const Parameters &parameters);
  std::optional<std::string> readTemplate(const Path &path);
  std::optional<std::string> listTemplates();
  std::optional<std::string> deleteTemplate(const Path &path);
  std::optional<std::string> createAlphabet(const Path &path,
                                            const Parameters &parameters);
  std::optional<std::string> updateAlphabet(const Path &path,
                                            const Parameters &parameters);
  std::optional<std::string> readAlphabet(const Path &path);
  std::optional<std::string> listAlphabets();
  std::optional<std::string> deleteAlphabet(const Path &path);
  std::optional<std::string>
  createTokenizationStore(const Path &path, const Parameters &parameters);
  std::optional<std::string>
  updateTokenizationStore(const Path &path, const Parameters &parameters);
  std::optional<std::string> createStoreSchema(const Path &path,
                                               const Parameters &parameters);
  std::optional<std::string> updateStoreSchema(const Path &path,
                                               const Parameters &parameters);
  std::optional<std::string> readStore(const Path &path);
  std::optional<std::string> listStores();
  std::optional<std::string> deleteStore(const Path &path);
  std::optional<std::string> encode(const Path &path,
                                    const Parameters &parameters);
  std::optional<std::string> decode(const Path &path,
                                    const Parameters &parameters);
  std::optional<std::string> validateToken(const Path &path,
                                           const Parameters &parameters);
  std::optional<std::string> checkTokenization(const Path &path,
                                               const Parameters &parameters);
  std::optional<std::string>
  retrieveTokenMetadata(const Path &path, const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

namespace Identity {
class Entity {
public:
  explicit Entity(const Client &client) : client_(client) {}

  std::optional<std::string> create(const Parameters &parameters);
  std::optional<std::string> readById(const Path &path);
  std::optional<std::string> updateById(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> deleteById(const Path &path);
  std::optional<std::string> batchDeleteById(const Parameters &parameters);
  std::optional<std::string> listById();
  std::optional<std::string> createByName(const Path &path,
                                          const Parameters &parameters);
  std::optional<std::string> updateByName(const Path &path,
                                          const Parameters &parameters);
  std::optional<std::string> readByName(const Path &path);
  std::optional<std::string> deleteByName(const Path &path);
  std::optional<std::string> listByName();
  [[deprecated("listing by name takes no path: use listByName()")]]
  std::optional<std::string> listByName(const Path &path);
  std::optional<std::string> merge(const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class EntityAlias {
public:
  explicit EntityAlias(const Client &client) : client_(client) {}

  std::optional<std::string> create(const Parameters &parameters);
  std::optional<std::string> readById(const Path &path);
  std::optional<std::string> updateById(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> deleteById(const Path &path);
  std::optional<std::string> listById();

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Group {
public:
  explicit Group(const Client &client) : client_(client) {}

  std::optional<std::string> create(const Parameters &parameters);
  std::optional<std::string> readById(const Path &path);
  std::optional<std::string> updateById(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> deleteById(const Path &path);
  std::optional<std::string> listById();
  std::optional<std::string> createByName(const Path &path,
                                          const Parameters &parameters);
  std::optional<std::string> updateByName(const Path &path,
                                          const Parameters &parameters);
  std::optional<std::string> readByName(const Path &path);
  std::optional<std::string> deleteByName(const Path &path);
  std::optional<std::string> listByName();
  [[deprecated("listing by name takes no path: use listByName()")]]
  std::optional<std::string> listByName(const Path &path);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class GroupAlias {
public:
  explicit GroupAlias(const Client &client) : client_(client) {}

  std::optional<std::string> create(const Parameters &parameters);
  std::optional<std::string> readById(const Path &path);
  std::optional<std::string> updateById(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> deleteById(const Path &path);
  std::optional<std::string> listById();

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class IdentityTokens {
public:
  explicit IdentityTokens(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> readConfigurations();
  std::optional<std::string> createNamedKey(const Path &path,
                                            const Parameters &parameters);
  std::optional<std::string> readNamedKey(const Path &path);
  std::optional<std::string> deleteNamedKey(const Path &path);
  std::optional<std::string> listNamedKeys();
  std::optional<std::string> rotateNamedKey(const Path &path,
                                            const Parameters &parameters);
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> updateRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> readRole(const Path &path);
  std::optional<std::string> deleteRole(const Path &path);
  std::optional<std::string> listRoles();
  std::optional<std::string> generateSignedIdToken(const Path &path);
  std::optional<std::string>
  introspectSignedIdToken(const Parameters &parameters);
  [[deprecated("introspection takes no path: use "
               "introspectSignedIdToken(parameters)")]]
  std::optional<std::string>
  introspectSignedIdToken(const Path &path, const Parameters &parameters);
  std::optional<std::string> readWellKnownConfigurations();
  std::optional<std::string> readActivePublicKeys();

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Lookup {
public:
  explicit Lookup(const Client &client) : client_(client) {}

  std::optional<std::string> lookupEntity(const Parameters &parameters);
  std::optional<std::string> lookupGroup(const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};
} // namespace Identity

class CloudFoundry {
public:
  explicit CloudFoundry(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> readConfig();
  std::optional<std::string> deleteConfig();
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> readRole(const Path &path);
  std::optional<std::string> deleteRole(const Path &path);
  std::optional<std::string> listRoles();
  std::optional<std::string> login(const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class GitHub {
public:
  explicit GitHub(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> readConfig();
  std::optional<std::string> mapGithubTeams(const Path &path,
                                            const Parameters &parameters);
  std::optional<std::string> readTeamMapping(const Path &path);
  std::optional<std::string> mapGithubUsers(const Path &path,
                                            const Parameters &parameters);
  std::optional<std::string> readUserMapping(const Path &path);
  std::optional<std::string> login(const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class JwtOidc {
public:
  explicit JwtOidc(const Client &client)
      : client_(client), mount_(Path{"jwt"}) {}
  JwtOidc(const Client &client, Path path)
      : client_(client), mount_(std::move(path)) {}

  std::optional<std::string> configure(const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string> readConfig() const;
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string> readRole(const Path &path) const;
  [[nodiscard]] std::optional<std::string> listRoles() const;
  std::optional<std::string> deleteRole(const Path &path) const;
  [[nodiscard]] std::optional<std::string>
  oidcAuthorizationUrlRequest(const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string> oidcCallback() const;
  [[nodiscard]] std::optional<std::string>
  jwtLogin(const Parameters &parameters) const;

private:
  [[nodiscard]] Url getUrl(const Path &path) const;

  const Client &client_;
  const Path mount_;
};

class Kerberos {
public:
  explicit Kerberos(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> readConfig();
  std::optional<std::string> configureLdap(const Parameters &parameters);
  std::optional<std::string> readLdapConfig();
  std::optional<std::string> listGroups();
  std::optional<std::string> readGroup(const Path &path);
  std::optional<std::string> createGroup(const Path &path,
                                         const Parameters &parameters);
  std::optional<std::string> updateGroup(const Path &path,
                                         const Parameters &parameters);
  std::optional<std::string> deleteGroup(const Path &path);
  std::optional<std::string> login(const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Kubernetes {
public:
  explicit Kubernetes(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> readConfig();
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> readRole(const Path &path);
  std::optional<std::string> listRoles();
  std::optional<std::string> deleteRole(const Path &path);
  std::optional<std::string> login(const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class OCI {
public:
  explicit OCI(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> readConfig();
  std::optional<std::string> createRole(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> readRole(const Path &path);
  std::optional<std::string> listRoles();
  std::optional<std::string> deleteRole(const Path &path);
  std::optional<std::string> login(const Path &path,
                                   const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Okta {
public:
  explicit Okta(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> readConfig();
  std::optional<std::string> listUsers();
  std::optional<std::string> registerUser(const Path &path,
                                          const Parameters &parameters);
  std::optional<std::string> readUser(const Path &path);
  std::optional<std::string> deleteUser(const Path &path);
  std::optional<std::string> listGroups();
  std::optional<std::string> registerGroup(const Path &path,
                                           const Parameters &parameters);
  std::optional<std::string> readGroup(const Path &path);
  std::optional<std::string> deleteGroup(const Path &path);
  std::optional<std::string> login(const Path &path,
                                   const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Radius {
public:
  explicit Radius(const Client &client) : client_(client) {}

  std::optional<std::string> configure(const Parameters &parameters);
  std::optional<std::string> registerUser(const Path &path,
                                          const Parameters &parameters);
  std::optional<std::string> readUser(const Path &path);
  std::optional<std::string> deleteUser(const Path &path);
  std::optional<std::string> listUsers();
  std::optional<std::string> login(const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Tls {
public:
  explicit Tls(const Client &client) : client_(client) {}

  [[nodiscard]] std::optional<std::string>
  createRole(const Path &path, const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string> readRole(const Path &path) const;
  [[nodiscard]] std::optional<std::string> listRoles() const;
  [[nodiscard]] std::optional<std::string> deleteRole(const Path &path) const;
  [[nodiscard]] std::optional<std::string>
  createCrl(const Path &path, const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string> readCrl(const Path &path) const;
  [[nodiscard]] std::optional<std::string> deleteCrl(const Path &path) const;
  [[nodiscard]] std::optional<std::string>
  configure(const Parameters &parameters) const;
  [[nodiscard]] std::optional<std::string>
  login(const Parameters &parameters) const;

private:
  [[nodiscard]] Url getUrl(const Path &path) const;

  const Client &client_;
};

class UserPass {
public:
  explicit UserPass(const Client &client) : client_(client) {}

  std::optional<std::string> createUser(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> updateUser(const Path &path,
                                        const Parameters &parameters);
  std::optional<std::string> readUser(const Path &path);
  std::optional<std::string> deleteUser(const Path &path);
  std::optional<std::string> updatePassword(const Path &path,
                                            const Parameters &parameters);
  std::optional<std::string> updatePolicy(const Path &path,
                                          const Parameters &parameters);
  std::optional<std::string> listUsers();
  std::optional<std::string> login(const Path &path,
                                   const Parameters &parameters);

private:
  Url getUrl(const Path &path);

  const Client &client_;
};

class Tokens {
public:
  explicit Tokens(const Client &client) : client_(client) {}

  std::optional<std::string> listAccessors();
  std::optional<std::string> createToken(const Parameters &parameters);
  std::optional<std::string> createTokenOrphan(const Parameters &parameters);
  std::optional<std::string> createTokenWithRole(const Path &path,
                                                 const Parameters &parameters);
  std::optional<std::string> createWrappedToken(const Parameters &parameters,
                                                const TTL &ttl);
  std::optional<std::string> lookupToken(const Parameters &parameters);
  std::optional<std::string> lookupTokenSelf();
  std::optional<std::string> lookupTokenAccessor(const Parameters &parameters);
  std::optional<std::string> renewToken(const Parameters &parameters);
  std::optional<std::string> renewTokenSelf(const Parameters &parameters);
  std::optional<std::string> renewTokenAccessor(const Parameters &parameters);
  std::optional<std::string> revokeToken(const Parameters &parameters);
  std::optional<std::string> revokeTokenSelf();
  std::optional<std::string> revokeTokenAccessor(const Parameters &parameters);
  std::optional<std::string>
  revokeTokenAndOrphanChildren(const Parameters &parameters);
  std::optional<std::string> readTokenRole(const Path &path);
  std::optional<std::string> listTokenRoles();
  std::optional<std::string> createTokenRole(const Path &path,
                                             const Parameters &parameters);
  std::optional<std::string> deleteTokenRole(const Path &path);
  std::optional<std::string> tidyTokens();

private:
  Url getUrl(const Path &path);

  const Client &client_;
};
} // namespace Vault

#ifdef _MSC_VER
#pragma warning(pop)
#endif
