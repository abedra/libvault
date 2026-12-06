#include "VaultClient.h"
#include "json.hpp"
#include "support/CreateJson.h"
#include <utility>

namespace {
std::optional<std::string>
bodyOf(const Vault::Client &client,
       const std::optional<Vault::HttpResponse> &response) {
  if (Vault::HttpClient::is_success(response)) {
    return response.value().body.value();
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}
} // namespace

std::optional<std::string> Vault::HttpConsumer::get(const Vault::Client &client,
                                                    const Vault::Url &url) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  auto response =
      client.getHttpClient().get(url, client.getToken(), client.getNamespace());

  if (HttpClient::is_success(response)) {
    return {response.value().body.value()};
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string>
Vault::HttpConsumer::unauthenticated_get(const Vault::Client &client,
                                         const Vault::Url &url) {
  auto response =
      client.getHttpClient().get(url, Token{}, client.getNamespace());

  if (HttpClient::is_success(response)) {
    return {response.value().body.value()};
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string>
Vault::HttpConsumer::list(const Vault::Client &client, const Vault::Url &url) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  auto response = client.getHttpClient().list(url, client.getToken(),
                                              client.getNamespace());

  if (HttpClient::is_success(response)) {
    return {response.value().body.value()};
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string> Vault::HttpConsumer::del(const Vault::Client &client,
                                                    const Vault::Url &url) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  auto response =
      client.getHttpClient().del(url, client.getToken(), client.getNamespace());

  if (HttpClient::is_success(response)) {
    return {response.value().body.value()};
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string>
Vault::HttpConsumer::post(const Vault::Client &client, const Vault::Url &url,
                          const Vault::Parameters &parameters,
                          const Vault::CurlHeaderCallback &headerCallback) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  nlohmann::json json = helpers::create_json(parameters);

  auto response =
      client.getHttpClient().post(url, client.getToken(), client.getNamespace(),
                                  json.dump(), headerCallback);

  if (HttpClient::is_success(response)) {
    return {response.value().body.value()};
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string>
Vault::HttpConsumer::post(const Vault::Client &client, const Vault::Url &url,
                          const Parameters &parameters) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  nlohmann::json json = helpers::create_json(parameters);

  auto response = client.getHttpClient().post(
      url, client.getToken(), client.getNamespace(), json.dump());

  if (HttpClient::is_success(response)) {
    return response.value().body.value();
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string>
Vault::HttpConsumer::unauthenticated_post(const Vault::Client &client,
                                          const Vault::Url &url,
                                          const Parameters &parameters) {
  nlohmann::json json = helpers::create_json(parameters);

  auto response = client.getHttpClient().post(
      url, Token{}, client.getNamespace(), json.dump());

  if (HttpClient::is_success(response)) {
    return response.value().body.value();
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string>
Vault::HttpConsumer::post(const Vault::Client &client, const Vault::Url &url,
                          const Parameters &parameters,
                          const Parameters &options, const Parameters &config) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  nlohmann::json json = helpers::create_json(parameters);
  json["options"] = helpers::create_json(options);
  json["config"] = helpers::create_json(config);

  auto response = client.getHttpClient().post(
      url, client.getToken(), client.getNamespace(), json.dump());

  if (HttpClient::is_success(response)) {
    return response.value().body.value();
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string>
Vault::HttpConsumer::post(const Vault::Client &client, const Vault::Url &url,
                          const Parameters &parameters,
                          const JsonProducer &jsonProducer) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  auto response = client.getHttpClient().post(
      url, client.getToken(), client.getNamespace(), jsonProducer(parameters));

  if (HttpClient::is_success(response)) {
    return response.value().body.value();
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string>
Vault::HttpConsumer::put(const Vault::Client &client, const Vault::Url &url,
                         const Parameters &parameters) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  nlohmann::json json = helpers::create_json(parameters);

  auto response = client.getHttpClient().put(
      url, client.getToken(), client.getNamespace(), json.dump());

  if (HttpClient::is_success(response)) {
    return response.value().body.value();
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string>
Vault::HttpConsumer::put(const Vault::Client &client, const Vault::Url &url,
                         const Parameters &parameters,
                         const Parameters &options) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  nlohmann::json json = helpers::create_json(parameters);
  json["options"] = helpers::create_json(options);

  auto response = client.getHttpClient().put(
      url, client.getToken(), client.getNamespace(), json.dump());

  if (HttpClient::is_success(response)) {
    return response.value().body.value();
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string>
Vault::HttpConsumer::put(const Client &client, const Url &url,
                         const Parameters &parameters,
                         const JsonProducer &jsonProducer) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  auto response = client.getHttpClient().put(
      url, client.getToken(), client.getNamespace(), jsonProducer(parameters));

  if (HttpClient::is_success(response)) {
    return response.value().body.value();
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<Vault::AuthenticationResponse>
Vault::HttpConsumer::authenticate(const Vault::Client &client,
                                  const Vault::Url &url,
                                  const NoArgJsonProducer &jsonProducer) {
  auto response = client.getHttpClient().post(
      url, client.getToken(), client.getNamespace(), jsonProducer());

  if (HttpClient::is_success(response)) {
    const auto &body = response.value().body;
    if (auto token =
            helpers::extract_string(body.value(), {"auth", "client_token"})) {
      return AuthenticationResponse{body, Vault::Token{std::move(*token)}};
    }
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<Vault::AuthenticationResponse> Vault::HttpConsumer::authenticate(
    const Vault::Client &client, const Vault::Url &url, const Certificate &cert,
    const Certificate &key) {

  auto response =
      client.getHttpClient().post(url, cert, key, client.getNamespace());

  if (HttpClient::is_success(response)) {
    const auto &body = response.value().body;
    if (auto token =
            helpers::extract_string(body.value(), {"auth", "client_token"})) {
      return AuthenticationResponse{body, Vault::Token{std::move(*token)}};
    }
  }

  if (response) {
    client.getHttpClient().handleResponseError(response.value());
  }

  return std::nullopt;
}

std::optional<std::string>
Vault::HttpConsumer::del(const Vault::Client &client, const Vault::Url &url,
                         const Parameters &parameters) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  return bodyOf(client, client.getHttpClient().del(
                            url, client.getToken(), client.getNamespace(),
                            helpers::create_json(parameters).dump()));
}

std::optional<std::string>
Vault::HttpConsumer::patch(const Vault::Client &client, const Vault::Url &url,
                           const Parameters &parameters) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  return bodyOf(client, client.getHttpClient().patch(
                            url, client.getToken(), client.getNamespace(),
                            helpers::create_json(parameters).dump()));
}

std::optional<std::string>
Vault::HttpConsumer::postRaw(const Vault::Client &client, const Vault::Url &url,
                             const std::string &body) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  return bodyOf(client,
                client.getHttpClient().post(url, client.getToken(),
                                            client.getNamespace(), body));
}

bool Vault::HttpConsumer::stream(const Vault::Client &client,
                                 const Vault::Url &url,
                                 const Vault::StreamCallback &callback) {
  if (!client.is_authenticated()) {
    return false;
  }

  return bodyOf(client,
                client.getHttpClient().stream(url, client.getToken(),
                                              client.getNamespace(), callback))
      .has_value();
}

std::optional<std::string>
Vault::HttpConsumer::patch(const Vault::Client &client, const Vault::Url &url,
                           const Parameters &parameters,
                           const JsonProducer &jsonProducer) {
  if (!client.is_authenticated()) {
    return std::nullopt;
  }

  return bodyOf(client, client.getHttpClient().patch(url, client.getToken(),
                                                     client.getNamespace(),
                                                     jsonProducer(parameters)));
}
