#include "VaultClient.h"
#include "support/CreateJson.h"
#include "support/Mount.h"

std::optional<std::string>
Vault::Transit::createKey(const Path &path, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"keys/" + path}), parameters);
}

std::optional<std::string> Vault::Transit::readKey(const Path &path) {
  return HttpConsumer::get(client_, getUrl(Path{"keys/" + path}));
}

std::optional<std::string> Vault::Transit::deleteKey(const Path &path) {
  return HttpConsumer::del(client_, getUrl(Path{"keys/" + path}));
}

std::optional<std::string> Vault::Transit::listKeys() {
  return HttpConsumer::list(client_, getUrl(Path{"keys"}));
}

std::optional<std::string>
Vault::Transit::updateKeyConfiguration(const Path &path,
                                       const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"keys/" + path + "/config"}),
                            parameters);
}

std::optional<std::string> Vault::Transit::rotateKey(const Path &path) {
  return HttpConsumer::post(client_, getUrl(Path{"keys/" + path + "/rotate"}),
                            Parameters{});
}

std::optional<std::string> Vault::Transit::exportKey(const KeyType &keyType,
                                                     const Path &path,
                                                     const Path &version) {
  return HttpConsumer::get(
      client_, getUrl(Path{"export/" + keyType + "/" + path + "/" + version}));
}

std::optional<std::string>
Vault::Transit::encrypt(const Path &path, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"encrypt/" + path}),
                            parameters);
}

std::optional<std::string>
Vault::Transit::decrypt(const Path &path, const Parameters &parameters) {
  auto response =
      HttpConsumer::post(client_, getUrl(Path{"decrypt/" + path}), parameters);

  if (!response) {
    return std::nullopt;
  }

  auto encoded_text =
      helpers::extract_string(response.value(), {"data", "plaintext"});
  if (!encoded_text) {
    return std::nullopt;
  }

  return Base64::decode(encoded_text.value());
}

std::optional<std::string>
Vault::Transit::rewrap(const Path &path, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"rewrap/" + path}),
                            parameters);
}

std::optional<std::string>
Vault::Transit::generateDataKey(const Path &path,
                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"datakey/plaintext/" + path}),
                            parameters);
}

std::optional<std::string>
Vault::Transit::generateWrappedDataKey(const Path &path,
                                       const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"datakey/wrapped/" + path}),
                            parameters);
}

std::optional<std::string>
Vault::Transit::generateRandomBytes(int num_bytes,
                                    const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"random/" + std::to_string(num_bytes)}), parameters);
}

std::optional<std::string> Vault::Transit::hash(const Algorithm &algorithm,
                                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"hash/" + algorithm}),
                            parameters);
}

std::optional<std::string> Vault::Transit::hmac(const Path &key,
                                                const Algorithm &algorithm,
                                                const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"hmac/" + key + "/" + algorithm}), parameters);
}

std::optional<std::string> Vault::Transit::sign(const Path &key,
                                                const Algorithm &algorithm,
                                                const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"sign/" + key + "/" + algorithm}), parameters);
}

std::optional<std::string>
Vault::Transit::verify(const Path &key, const Algorithm &algorithm,
                       const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"verify/" + key + "/" + algorithm}), parameters);
}

std::optional<std::string> Vault::Transit::backup(const Path &path) {
  return HttpConsumer::get(client_, getUrl(Path{"backup/" + path}));
}

std::optional<std::string>
Vault::Transit::restore(const Path &path, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"restore/" + path}),
                            parameters);
}

std::optional<std::string> Vault::Transit::trim(const Path &path,
                                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"keys/" + path + "/trim"}),
                            parameters);
}

std::optional<std::string>
Vault::Transit::configureCache(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"cache-config"}), parameters);
}

std::optional<std::string> Vault::Transit::readCacheConfiguration() {
  return HttpConsumer::get(client_, getUrl(Path{"cache-config"}));
}

Vault::Url Vault::Transit::getUrl(const Path &path) {
  return client_.getUrl(helpers::mount_url(mount_), path);
}

std::optional<std::string> Vault::Transit::sign(const Path &key,
                                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"sign/" + key}), parameters);
}

std::optional<std::string>
Vault::Transit::verify(const Path &key, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"verify/" + key}), parameters);
}

std::optional<std::string>
Vault::Transit::rotateKey(const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"keys/" + name + "/rotate"}),
                            parameters);
}

std::optional<std::string>
Vault::Transit::importKey(const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"keys/" + name + "/import"}),
                            parameters);
}

std::optional<std::string>
Vault::Transit::importKeyVersion(const Path &name,
                                 const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"keys/" + name + "/import_version"}), parameters);
}

std::optional<std::string>
Vault::Transit::generateCsr(const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"keys/" + name + "/csr"}),
                            parameters);
}

std::optional<std::string>
Vault::Transit::setCertificate(const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"keys/" + name + "/set-certificate"}), parameters);
}

std::optional<std::string> Vault::Transit::readWrappingKey() {
  return HttpConsumer::get(client_, getUrl(Path{"wrapping_key"}));
}

std::optional<std::string> Vault::Transit::byokExport(const Path &destination,
                                                      const Path &source) {
  return HttpConsumer::get(
      client_, getUrl(Path{"byok-export/" + destination + "/" + source}));
}

std::optional<std::string> Vault::Transit::byokExport(const Path &destination,
                                                      const Path &source,
                                                      const Path &version) {
  return HttpConsumer::get(client_, getUrl(Path{"byok-export/" + destination +
                                                "/" + source + "/" + version}));
}

std::optional<std::string> Vault::Transit::readKeysConfiguration() {
  return HttpConsumer::get(client_, getUrl(Path{"config/keys"}));
}

std::optional<std::string>
Vault::Transit::configureKeys(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"config/keys"}), parameters);
}

std::optional<std::string>
Vault::Transit::generateDataKeys(const Path &type, const Path &name,
                                 const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"datakeys/" + type + "/" + name}), parameters);
}

std::optional<std::string>
Vault::Transit::generateDerivedKeys(const Path &type, const Path &name,
                                    const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"derivedkeys/" + type + "/" + name}), parameters);
}

std::optional<std::string>
Vault::Transit::generateRandomBytes(const Path &source,
                                    const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"random/" + source}),
                            parameters);
}

std::optional<std::string> Vault::Transit::hash(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"hash"}), parameters);
}

std::optional<std::string> Vault::Transit::hmac(const Path &name,
                                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"hmac/" + name}), parameters);
}

std::optional<std::string>
Vault::Transit::restore(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"restore"}), parameters);
}

std::optional<std::string> Vault::Transit::cmac(const Path &name,
                                                const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"cmac/" + name}), parameters);
}

std::optional<std::string>
Vault::Transit::rotateKeyAlgorithm(const Path &name,
                                   const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"keys/" + name + "/algorithm"}), parameters);
}

std::optional<std::string> Vault::Transit::readKeyVersion(const Path &name,
                                                          const Path &version) {
  return HttpConsumer::get(client_,
                           getUrl(Path{"keys/" + name + "/" + version}));
}
