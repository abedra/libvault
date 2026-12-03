#pragma once
#include <string>
#include <string_view>

namespace helpers {

// Percent-encodes `path` for use as the path of a URL. Keeps the characters
// RFC 3986 allows in a path (unreserved, sub-delims, ':', '@') and '/', which
// separates Vault path segments; encodes everything else, including '%', so
// '?', '#', spaces and non-ASCII bytes reach Vault as part of the path.
//
// Dot segments ("..") are left as they are: HttpClient sends paths without
// resolving them (CURLOPT_PATH_AS_IS), and Vault answers them with a redirect,
// which the client does not follow.
inline std::string encode_path(std::string_view path) {
  constexpr std::string_view keep = "-._~!$&'()*+,;=:@/";
  constexpr std::string_view hex = "0123456789ABCDEF";

  std::string encoded;
  encoded.reserve(path.size());
  for (const char ch : path) {
    const auto c = static_cast<unsigned char>(ch);
    const bool alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                       (c >= '0' && c <= '9');
    if (alnum || (c != 0 && keep.find(ch) != std::string_view::npos)) {
      encoded += ch;
    } else {
      encoded += '%';
      encoded += hex[c >> 4];
      encoded += hex[c & 0x0F];
    }
  }
  return encoded;
}

} // namespace helpers
