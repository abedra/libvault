#pragma once
#include "VaultClient.h"
#include "json.hpp"
#include <initializer_list>
#include <optional>
#include <string>
#include <vector>

namespace helpers {

inline nlohmann::json create_json(const Vault::Parameters &parameters) {
  nlohmann::json json = nlohmann::json::object();
  for (auto &[key, value] : parameters) {
    if (std::holds_alternative<std::string>(value)) {
      json[key] = std::get<std::string>(value);
    } else if (std::holds_alternative<int>(value)) {
      json[key] = std::get<int>(value);
    } else if (std::holds_alternative<std::vector<std::string>>(value)) {
      json[key] = std::get<std::vector<std::string>>(value);
    } else if (std::holds_alternative<Vault::Map>(value)) {
      auto map = std::get<Vault::Map>(value);
      nlohmann::json j;
      for (auto &[map_key, map_value] : map) {
        j[map_key] = map_value;
      }
      json[key] = j;
    }
  }
  return json;
}

// Walks `keys` into the JSON document in `body` and returns the string found
// there. Returns std::nullopt, without throwing, if the body is not valid JSON,
// a key is missing, or the value is not a string.
inline std::optional<std::string>
extract_string(const std::string &body,
               std::initializer_list<const char *> keys) {
  const auto json = nlohmann::json::parse(body, nullptr, false);
  if (json.is_discarded()) {
    return std::nullopt;
  }

  const nlohmann::json *node = &json;
  for (const auto *key : keys) {
    if (!node->is_object()) {
      return std::nullopt;
    }
    auto it = node->find(key);
    if (it == node->end()) {
      return std::nullopt;
    }
    node = &*it;
  }

  if (!node->is_string()) {
    return std::nullopt;
  }
  return node->get<std::string>();
}

} // namespace helpers
