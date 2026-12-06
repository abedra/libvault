#include "VaultClient.h"
#include <algorithm>
#include <cstdint>
#include <curl/curl.h>
#include <limits>
#include <utility>

namespace {
// Sets the request body. The size is given explicitly so that a body holding
// NUL bytes, such as a raft snapshot, is sent whole.
void setBody(CURL *curl, const std::string &value) {
  curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE,
                   static_cast<curl_off_t>(value.size()));
  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, value.c_str());
}

// curl reads integer options as long, which is 32 bits on Windows. Convert
// explicitly, saturating values that do not fit. The parentheses around min
// and max stop windows.h's min and max macros from expanding.
long toCurlLong(int64_t value) {
  return static_cast<long>(
      std::clamp<int64_t>(value, (std::numeric_limits<long>::min)(),
                          (std::numeric_limits<long>::max)()));
}
} // namespace

Vault::HttpClient::HttpClient(Vault::Config config)
    : config_(std::move(config)),
      errorCallback_([&]([[maybe_unused]] const std::string &err) {}),
      responseErrorCallback_([&]([[maybe_unused]] const HttpResponse &err) {}) {
}

Vault::HttpClient::HttpClient(Vault::Config config,
                              HttpErrorCallback errorCallback,
                              ResponseErrorCallback responseErrorCallback)
    : config_(std::move(config)), errorCallback_(std::move(errorCallback)),
      responseErrorCallback_(std::move(responseErrorCallback)) {}

bool Vault::HttpClient::is_success(std::optional<HttpResponse> response) {
  return response && (response.value().statusCode.value() >= 200 &&
                      response.value().statusCode.value() < 300);
}

std::optional<Vault::HttpResponse>
Vault::HttpClient::get(const Vault::Url &url, const Vault::Token &token,
                       const Vault::Namespace &ns) const {
  return executeRequest(
      url, token, ns, [&]([[maybe_unused]] CURL *curl) {},
      [&](curl_slist *chunk) { return chunk; }, errorCallback_);
}

std::optional<Vault::HttpResponse>
Vault::HttpClient::post(const Vault::Url &url, const Vault::Token &token,
                        const Vault::Namespace &ns,
                        const std::string &value) const {
  return executeRequest(
      url, token, ns, [&](CURL *curl) { setBody(curl, value); },
      [&](curl_slist *chunk) { return chunk; }, errorCallback_);
}

std::optional<Vault::HttpResponse>
Vault::HttpClient::post(const Vault::Url &url, const Vault::Token &token,
                        const Vault::Namespace &ns, const std::string &value,
                        const Vault::CurlHeaderCallback &headerCallback) const {
  return executeRequest(
      url, token, ns, [&](CURL *curl) { setBody(curl, value); }, headerCallback,
      errorCallback_);
}

std::optional<Vault::HttpResponse>
Vault::HttpClient::post(const Vault::Url &url, const Vault::Certificate &cert,
                        const Vault::Certificate &key,
                        const Vault::Namespace &ns) const {
  return executeRequest(
      url, Token{}, ns,
      [&](CURL *curl) {
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "");
        curl_easy_setopt(curl, CURLOPT_SSLCERTTYPE, "PEM");
        curl_easy_setopt(curl, CURLOPT_SSLCERT, cert.value().c_str());
        curl_easy_setopt(curl, CURLOPT_SSLKEY, key.value().c_str());
      },
      [&](curl_slist *chunk) { return chunk; }, errorCallback_);
}

std::optional<Vault::HttpResponse>
Vault::HttpClient::put(const Vault::Url &url, const Vault::Token &token,
                       const Vault::Namespace &ns,
                       const std::string &value) const {
  return executeRequest(
      url, token, ns,
      [&](CURL *curl) {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "PUT");
        setBody(curl, value);
      },
      [&](curl_slist *chunk) { return chunk; }, errorCallback_);
}

std::optional<Vault::HttpResponse>
Vault::HttpClient::del(const Vault::Url &url, const Vault::Token &token,
                       const Vault::Namespace &ns) const {
  return executeRequest(
      url, token, ns,
      [&](CURL *curl) {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "DELETE");
      },
      [&](curl_slist *chunk) { return chunk; }, errorCallback_);
}

std::optional<Vault::HttpResponse>
Vault::HttpClient::del(const Vault::Url &url, const Vault::Token &token,
                       const Vault::Namespace &ns,
                       const std::string &value) const {
  return executeRequest(
      url, token, ns,
      [&](CURL *curl) {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "DELETE");
        setBody(curl, value);
      },
      [&](curl_slist *chunk) { return chunk; }, errorCallback_);
}

std::optional<Vault::HttpResponse>
Vault::HttpClient::patch(const Vault::Url &url, const Vault::Token &token,
                         const Vault::Namespace &ns,
                         const std::string &value) const {
  // Vault answers a PATCH with any other content type with 415.
  return executeRequest(
      url, token, ns,
      [&](CURL *curl) {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "PATCH");
        setBody(curl, value);
      },
      [&](curl_slist *chunk) { return chunk; }, errorCallback_,
      "application/merge-patch+json");
}

std::optional<Vault::HttpResponse>
Vault::HttpClient::stream(const Vault::Url &url, const Vault::Token &token,
                          const Vault::Namespace &ns,
                          const Vault::StreamCallback &callback) const {
  // A stream runs until it is stopped, and may be quiet for a long time, so
  // neither the request timeout nor the low speed limit applies.
  return executeRequest(
      url, token, ns,
      [&](CURL *curl) {
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 0L);
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 0L);
      },
      [&](curl_slist *chunk) { return chunk; }, errorCallback_,
      "application/json", &callback);
}

std::optional<Vault::HttpResponse>
Vault::HttpClient::list(const Vault::Url &url, const Vault::Token &token,
                        const Vault::Namespace &ns) const {
  return executeRequest(
      url, token, ns,
      [&](CURL *curl) {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "LIST");
      },
      [&](curl_slist *chunk) { return chunk; }, errorCallback_);
}

void Vault::HttpClient::handleResponseError(
    const HttpResponse &response) const {
  return responseErrorCallback_(response);
}

std::optional<Vault::HttpResponse> Vault::HttpClient::executeRequest(
    const Vault::Url &url, const Vault::Token &token,
    const Vault::Namespace &ns, const Vault::CurlSetupCallback &setupCallback,
    const Vault::CurlHeaderCallback &curlHeaderCallback,
    const Vault::HttpErrorCallback &errorCallback,
    const std::string &contentType, const Vault::StreamCallback *sink) const {
  CurlWrapper curlWrapper{errorCallback};

  if (!token.empty()) {
    curlWrapper.appendHeader("X-Vault-Token: " + token);
  }

  if (!ns.empty()) {
    curlWrapper.appendHeader("X-Vault-Namespace: " + ns);
  }

  curlWrapper.appendHeader("Content-Type: " + contentType);
  curlWrapper.setupHeaders(curlHeaderCallback);

  if (config_.getVerify()) {
    if (!config_.getCaBundle().empty()) {
      curlWrapper.setOption(CURLOPT_CAINFO,
                            config_.getCaBundle().u8string().c_str());
    }

    curlWrapper.setOption(CURLOPT_SSL_VERIFYPEER, 1L);
    curlWrapper.setOption(CURLOPT_SSL_VERIFYHOST, 2L);
  } else {
    curlWrapper.setOption(CURLOPT_SSL_VERIFYPEER, 0L);
    curlWrapper.setOption(CURLOPT_SSL_VERIFYHOST, 0L);
  }

  if (!config_.getTlsKeyExchangeGroups().empty()) {
    curlWrapper.setOption(CURLOPT_SSL_EC_CURVES,
                          config_.getTlsKeyExchangeGroups().c_str());
  }

  curlWrapper.setOption(CURLOPT_CONNECTTIMEOUT,
                        toCurlLong(config_.getConnectTimeout().value()));
  curlWrapper.setOption(CURLOPT_TIMEOUT,
                        toCurlLong(config_.getRequestTimeout().value()));
  curlWrapper.setOption(CURLOPT_LOW_SPEED_TIME,
                        toCurlLong(config_.getLowSpeedTimeout().value()));
  curlWrapper.setOption(CURLOPT_LOW_SPEED_LIMIT,
                        toCurlLong(config_.getLowSpeedLimit().value()));
  curlWrapper.setOption(CURLOPT_URL, url.value().c_str());
  // Send the path exactly as built: don't resolve ".." segments client-side,
  // which would let a path escape its mount. Vault redirects such paths, and
  // redirects are not followed.
  curlWrapper.setOption(CURLOPT_PATH_AS_IS, 1L);
  curlWrapper.setOption(CURLOPT_FOLLOWLOCATION, 0L);

  if (config_.getDebug()) {
    curlWrapper.setOption(CURLOPT_VERBOSE, 1L);
  }

  curlWrapper.setupOptions(setupCallback);

  return curlWrapper.execute(sink);
}
