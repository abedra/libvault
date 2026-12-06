#pragma once
#include "VaultClient.h"
#include <map>
#include <string>
#include <string_view>

namespace helpers {

// Percent-encodes `value` for use as a query string key or value: keeps only
// the characters RFC 3986 calls unreserved and encodes everything else.
inline std::string encode_query_component(std::string_view value) {
  constexpr std::string_view hex = "0123456789ABCDEF";

  std::string encoded;
  encoded.reserve(value.size());
  for (const char ch : value) {
    const auto c = static_cast<unsigned char>(ch);
    const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                            (c >= '0' && c <= '9') || c == '-' || c == '.' ||
                            c == '_' || c == '~';
    if (unreserved) {
      encoded += ch;
    } else {
      encoded += '%';
      encoded += hex[c >> 4];
      encoded += hex[c & 0x0F];
    }
  }
  return encoded;
}

// Appends `query` to `url` as a query string, with keys in sorted order so the
// URL is the same every time. A list value repeats its key; a map value, which
// has no query string form, is left out.
inline Vault::Url with_query(const Vault::Url &url,
                             const Vault::Parameters &query) {
  const std::map<std::string, Vault::ValueVariant> sorted(query.begin(),
                                                          query.end());
  std::string result = url.value();
  char separator = '?';
  const auto append = [&](const std::string &key, const std::string &value) {
    result += separator;
    result += encode_query_component(key);
    result += '=';
    result += encode_query_component(value);
    separator = '&';
  };

  for (const auto &[key, value] : sorted) {
    if (const auto *string = std::get_if<std::string>(&value)) {
      append(key, *string);
    } else if (const auto *number = std::get_if<int>(&value)) {
      append(key, std::to_string(*number));
    } else if (const auto *list =
                   std::get_if<std::vector<std::string>>(&value)) {
      for (const auto &item : *list) {
        append(key, item);
      }
    }
  }
  return Vault::Url{result};
}

} // namespace helpers
