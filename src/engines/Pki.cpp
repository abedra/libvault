#include "VaultClient.h"
#include "support/Mount.h"

std::optional<std::string> Vault::Pki::readCACertificate() const {
  return HttpConsumer::get(client_, getUrl(Path{"ca/pem"}));
}

std::optional<std::string> Vault::Pki::readCACertificateChain() const {
  return HttpConsumer::get(client_, getUrl(Path{"ca_chain"}));
}

std::optional<std::string>
Vault::Pki::generateRoot(const RootCertificateType &rootCertificateType,
                         const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"root/generate/" + rootCertificateType}),
      parameters);
}

std::optional<std::string> Vault::Pki::deleteRoot() const {
  return HttpConsumer::del(client_, getUrl(Path{"root"}));
}

std::optional<std::string>
Vault::Pki::setUrls(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"config/urls"}), parameters);
}

std::optional<std::string>
Vault::Pki::createRole(const Path &path, const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"roles/" + path}), parameters);
}

std::optional<std::string>
Vault::Pki::updateRole(const Path &path, const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"roles/" + path}), parameters);
}

std::optional<std::string> Vault::Pki::readRole(const Path &path) const {
  return HttpConsumer::get(client_, getUrl(Path{"roles/" + path}));
}

std::optional<std::string> Vault::Pki::listRoles() const {
  return HttpConsumer::list(client_, getUrl(Path{"roles"}));
}

std::optional<std::string> Vault::Pki::deleteRole(const Path &path) const {
  return HttpConsumer::del(client_, getUrl(Path{"roles/" + path}));
}

std::optional<std::string>
Vault::Pki::issue(const Path &path, const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"issue/" + path}), parameters);
}

std::optional<std::string> Vault::Pki::readCertificate(const Path &path) const {
  return HttpConsumer::get(client_, getUrl(Path{"cert/" + path}));
}

std::optional<std::string> Vault::Pki::listCertificates() const {
  return HttpConsumer::list(client_, getUrl(Path{"certs"}));
}

std::optional<std::string>
Vault::Pki::configureCA(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"config/ca"}), parameters);
}

std::optional<std::string> Vault::Pki::readCrlConfiguration() const {
  return HttpConsumer::get(client_, getUrl(Path{"config/crl"}));
}

std::optional<std::string>
Vault::Pki::setCrlConfiguration(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"config/crl"}), parameters);
}

std::optional<std::string> Vault::Pki::readURLs() const {
  return HttpConsumer::get(client_, getUrl(Path{"config/urls"}));
}

std::optional<std::string> Vault::Pki::readCRL() const {
  return HttpConsumer::get(client_, getUrl(Path{"crl/pem"}));
}

std::optional<std::string>
Vault::Pki::generateIntermediate(const KeyType &keyType,
                                 const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"intermediate/generate/" + keyType}), parameters);
}

std::optional<std::string>
Vault::Pki::signIntermediate(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"root/sign-intermediate"}),
                            parameters);
}

std::optional<std::string>
Vault::Pki::setSignedIntermediate(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"intermediate/set-signed"}),
                            parameters);
}

std::optional<std::string>
Vault::Pki::signSelfIssued(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"root/sign-self-issued"}),
                            parameters);
}

std::optional<std::string>
Vault::Pki::generateCertificate(const Path &path,
                                const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"issue/" + path}), parameters);
}

std::optional<std::string>
Vault::Pki::sign(const Path &path, const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"sign/" + path}), parameters);
}

std::optional<std::string>
Vault::Pki::signVerbatim(const Path &path, const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"sign-verbatim/" + path}),
                            parameters);
}

std::optional<std::string> Vault::Pki::rotateCrl() const {
  return HttpConsumer::get(client_, getUrl(Path{"crl/rotate"}));
}

std::optional<std::string>
Vault::Pki::tidy(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"tidy"}), parameters);
}

std::optional<std::string>
Vault::Pki::revokeCertificate(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"revoke"}), parameters);
}

std::optional<std::string> Vault::Pki::listRevoked() const {
  return HttpConsumer::list(client_, getUrl(Path{"certs/revoked"}));
}

Vault::Url Vault::Pki::getUrl(const Path &path) const {
  return client_.getUrl(helpers::mount_url(secretMount_), path);
}

std::optional<std::string> Vault::Pki::readCACertificateDer() const {
  return HttpConsumer::get(client_, getUrl(Path{"ca"}));
}

std::optional<std::string> Vault::Pki::readCACertificateJson() const {
  return HttpConsumer::get(client_, getUrl(Path{"cert/ca"}));
}

std::optional<std::string> Vault::Pki::readCACertificateChainJson() const {
  return HttpConsumer::get(client_, getUrl(Path{"cert/ca_chain"}));
}

std::optional<std::string>
Vault::Pki::readCertificateDer(const Path &serial) const {
  return HttpConsumer::get(client_, getUrl(Path{"cert/" + serial + "/raw"}));
}

std::optional<std::string>
Vault::Pki::readCertificatePem(const Path &serial) const {
  return HttpConsumer::get(client_,
                           getUrl(Path{"cert/" + serial + "/raw/pem"}));
}

std::optional<std::string> Vault::Pki::readCrlDer() const {
  return HttpConsumer::get(client_, getUrl(Path{"crl"}));
}

std::optional<std::string> Vault::Pki::readCrlJson() const {
  return HttpConsumer::get(client_, getUrl(Path{"cert/crl"}));
}

std::optional<std::string> Vault::Pki::readDeltaCrlDer() const {
  return HttpConsumer::get(client_, getUrl(Path{"crl/delta"}));
}

std::optional<std::string> Vault::Pki::readDeltaCrlPem() const {
  return HttpConsumer::get(client_, getUrl(Path{"crl/delta/pem"}));
}

std::optional<std::string> Vault::Pki::readDeltaCrlJson() const {
  return HttpConsumer::get(client_, getUrl(Path{"cert/delta-crl"}));
}

std::optional<std::string> Vault::Pki::rotateDeltaCrl() const {
  return HttpConsumer::get(client_, getUrl(Path{"crl/rotate-delta"}));
}

std::optional<std::string> Vault::Pki::readClusterConfiguration() const {
  return HttpConsumer::get(client_, getUrl(Path{"config/cluster"}));
}

std::optional<std::string>
Vault::Pki::configureCluster(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"config/cluster"}),
                            parameters);
}

std::optional<std::string> Vault::Pki::readIssuersConfiguration() const {
  return HttpConsumer::get(client_, getUrl(Path{"config/issuers"}));
}

std::optional<std::string>
Vault::Pki::configureIssuers(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"config/issuers"}),
                            parameters);
}

std::optional<std::string> Vault::Pki::readKeysConfiguration() const {
  return HttpConsumer::get(client_, getUrl(Path{"config/keys"}));
}

std::optional<std::string>
Vault::Pki::configureKeys(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"config/keys"}), parameters);
}

std::optional<std::string> Vault::Pki::readAutoTidyConfiguration() const {
  return HttpConsumer::get(client_, getUrl(Path{"config/auto-tidy"}));
}

std::optional<std::string>
Vault::Pki::configureAutoTidy(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"config/auto-tidy"}),
                            parameters);
}

std::optional<std::string> Vault::Pki::readAcmeConfiguration() const {
  return HttpConsumer::get(client_, getUrl(Path{"config/acme"}));
}

std::optional<std::string>
Vault::Pki::configureAcme(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"config/acme"}), parameters);
}

std::optional<std::string> Vault::Pki::tidyStatus() const {
  return HttpConsumer::get(client_, getUrl(Path{"tidy-status"}));
}

std::optional<std::string> Vault::Pki::cancelTidy() const {
  return HttpConsumer::post(client_, getUrl(Path{"tidy-cancel"}), Parameters{});
}

std::optional<std::string>
Vault::Pki::patchRole(const Path &name, const Parameters &parameters) const {
  return HttpConsumer::patch(client_, getUrl(Path{"roles/" + name}),
                             parameters);
}

std::optional<std::string>
Vault::Pki::signVerbatim(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"sign-verbatim"}), parameters);
}

std::optional<std::string>
Vault::Pki::revokeWithKey(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"revoke-with-key"}),
                            parameters);
}

std::optional<std::string> Vault::Pki::listIssuers() const {
  return HttpConsumer::list(client_, getUrl(Path{"issuers"}));
}

std::optional<std::string> Vault::Pki::readIssuer(const Path &ref) const {
  return HttpConsumer::get(client_, getUrl(Path{"issuer/" + ref}));
}

std::optional<std::string>
Vault::Pki::updateIssuer(const Path &ref, const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"issuer/" + ref}), parameters);
}

std::optional<std::string>
Vault::Pki::patchIssuer(const Path &ref, const Parameters &parameters) const {
  return HttpConsumer::patch(client_, getUrl(Path{"issuer/" + ref}),
                             parameters);
}

std::optional<std::string> Vault::Pki::deleteIssuer(const Path &ref) const {
  return HttpConsumer::del(client_, getUrl(Path{"issuer/" + ref}));
}

std::optional<std::string> Vault::Pki::readIssuerJson(const Path &ref) const {
  return HttpConsumer::get(client_, getUrl(Path{"issuer/" + ref + "/json"}));
}

std::optional<std::string> Vault::Pki::readIssuerDer(const Path &ref) const {
  return HttpConsumer::get(client_, getUrl(Path{"issuer/" + ref + "/der"}));
}

std::optional<std::string> Vault::Pki::readIssuerPem(const Path &ref) const {
  return HttpConsumer::get(client_, getUrl(Path{"issuer/" + ref + "/pem"}));
}

std::optional<std::string> Vault::Pki::readIssuerCrl(const Path &ref) const {
  return HttpConsumer::get(client_, getUrl(Path{"issuer/" + ref + "/crl"}));
}

std::optional<std::string> Vault::Pki::readIssuerCrlDer(const Path &ref) const {
  return HttpConsumer::get(client_, getUrl(Path{"issuer/" + ref + "/crl/der"}));
}

std::optional<std::string> Vault::Pki::readIssuerCrlPem(const Path &ref) const {
  return HttpConsumer::get(client_, getUrl(Path{"issuer/" + ref + "/crl/pem"}));
}

std::optional<std::string>
Vault::Pki::readIssuerDeltaCrl(const Path &ref) const {
  return HttpConsumer::get(client_,
                           getUrl(Path{"issuer/" + ref + "/crl/delta"}));
}

std::optional<std::string>
Vault::Pki::readIssuerDeltaCrlDer(const Path &ref) const {
  return HttpConsumer::get(client_,
                           getUrl(Path{"issuer/" + ref + "/crl/delta/der"}));
}

std::optional<std::string>
Vault::Pki::readIssuerDeltaCrlPem(const Path &ref) const {
  return HttpConsumer::get(client_,
                           getUrl(Path{"issuer/" + ref + "/crl/delta/pem"}));
}

std::optional<std::string>
Vault::Pki::issueWithIssuer(const Path &ref, const Path &role,
                            const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"issuer/" + ref + "/issue/" + role}), parameters);
}

std::optional<std::string>
Vault::Pki::signWithIssuer(const Path &ref, const Path &role,
                           const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"issuer/" + ref + "/sign/" + role}), parameters);
}

std::optional<std::string>
Vault::Pki::signVerbatimWithIssuer(const Path &ref,
                                   const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"issuer/" + ref + "/sign-verbatim"}), parameters);
}

std::optional<std::string>
Vault::Pki::signVerbatimWithIssuer(const Path &ref, const Path &role,
                                   const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"issuer/" + ref + "/sign-verbatim/" + role}),
      parameters);
}

std::optional<std::string>
Vault::Pki::signIntermediateWithIssuer(const Path &ref,
                                       const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"issuer/" + ref + "/sign-intermediate"}),
      parameters);
}

std::optional<std::string>
Vault::Pki::signSelfIssuedWithIssuer(const Path &ref,
                                     const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"issuer/" + ref + "/sign-self-issued"}), parameters);
}

std::optional<std::string> Vault::Pki::revokeIssuer(const Path &ref) const {
  return HttpConsumer::post(client_, getUrl(Path{"issuer/" + ref + "/revoke"}),
                            Parameters{});
}

std::optional<std::string>
Vault::Pki::resignCrls(const Path &ref, const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"issuer/" + ref + "/resign-crls"}), parameters);
}

std::optional<std::string>
Vault::Pki::signRevocationList(const Path &ref,
                               const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"issuer/" + ref + "/sign-revocation-list"}),
      parameters);
}

std::optional<std::string>
Vault::Pki::generateRootIssuer(const Path &type,
                               const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"issuers/generate/root/" + type}), parameters);
}

std::optional<std::string>
Vault::Pki::generateIntermediateIssuer(const Path &type,
                                       const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"issuers/generate/intermediate/" + type}),
      parameters);
}

std::optional<std::string>
Vault::Pki::importIssuerBundle(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"issuers/import/bundle"}),
                            parameters);
}

std::optional<std::string>
Vault::Pki::importIssuerCertificate(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"issuers/import/cert"}),
                            parameters);
}

std::optional<std::string>
Vault::Pki::rotateRoot(const Path &type, const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"root/rotate/" + type}),
                            parameters);
}

std::optional<std::string>
Vault::Pki::replaceRoot(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"root/replace"}), parameters);
}

std::optional<std::string>
Vault::Pki::crossSignIntermediate(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"intermediate/cross-sign"}),
                            parameters);
}

std::optional<std::string> Vault::Pki::listKeys() const {
  return HttpConsumer::list(client_, getUrl(Path{"keys"}));
}

std::optional<std::string> Vault::Pki::readKey(const Path &ref) const {
  return HttpConsumer::get(client_, getUrl(Path{"key/" + ref}));
}

std::optional<std::string>
Vault::Pki::updateKey(const Path &ref, const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"key/" + ref}), parameters);
}

std::optional<std::string> Vault::Pki::deleteKey(const Path &ref) const {
  return HttpConsumer::del(client_, getUrl(Path{"key/" + ref}));
}

std::optional<std::string>
Vault::Pki::generateKey(const Path &type, const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"keys/generate/" + type}),
                            parameters);
}

std::optional<std::string>
Vault::Pki::importKey(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"keys/import"}), parameters);
}

std::optional<std::string> Vault::Pki::exportKey(const Path &ref) const {
  return HttpConsumer::post(client_, getUrl(Path{"keys/" + ref + "/export"}),
                            Parameters{});
}

std::optional<std::string> Vault::Pki::createEabToken() const {
  return HttpConsumer::post(client_, getUrl(Path{"acme/new-eab"}),
                            Parameters{});
}

std::optional<std::string> Vault::Pki::listEabTokens() const {
  return HttpConsumer::list(client_, getUrl(Path{"eab"}));
}

std::optional<std::string> Vault::Pki::deleteEabToken(const Path &id) const {
  return HttpConsumer::del(client_, getUrl(Path{"eab/" + id}));
}

std::optional<std::string> Vault::Pki::listAcmeAccounts() const {
  return HttpConsumer::list(client_, getUrl(Path{"acme/mgmt/account/keyid"}));
}

std::optional<std::string> Vault::Pki::readAcmeAccount(const Path &id) const {
  return HttpConsumer::get(client_,
                           getUrl(Path{"acme/mgmt/account/keyid/" + id}));
}

std::optional<std::string>
Vault::Pki::updateAcmeAccount(const Path &id,
                              const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"acme/mgmt/account/keyid/" + id}), parameters);
}

std::optional<std::string> Vault::Pki::listRevocationQueue() const {
  return HttpConsumer::list(client_, getUrl(Path{"certs/revocation-queue"}));
}

std::optional<std::string> Vault::Pki::listUnifiedRevoked() const {
  return HttpConsumer::list(client_, getUrl(Path{"certs/unified-revoked"}));
}

std::optional<std::string>
Vault::Pki::readCertificates(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"batch/certs"}), parameters);
}

std::optional<std::string> Vault::Pki::listCertificateMetadata() const {
  return HttpConsumer::list(client_, getUrl(Path{"cert-metadata"}));
}

std::optional<std::string>
Vault::Pki::readCertificateMetadata(const Path &serial) const {
  return HttpConsumer::get(client_, getUrl(Path{"cert-metadata/" + serial}));
}

std::optional<std::string>
Vault::Pki::createKeyExport(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"export"}), parameters);
}

std::optional<std::string> Vault::Pki::listKeyExports() const {
  return HttpConsumer::list(client_, getUrl(Path{"export"}));
}

std::optional<std::string> Vault::Pki::readKeyExport(const Path &id) const {
  return HttpConsumer::get(client_, getUrl(Path{"export/" + id}));
}

std::optional<std::string> Vault::Pki::deleteKeyExport(const Path &id) const {
  return HttpConsumer::del(client_, getUrl(Path{"export/" + id}));
}

std::optional<std::string> Vault::Pki::readUnifiedCrl() const {
  return HttpConsumer::get(client_, getUrl(Path{"cert/unified-crl"}));
}

std::optional<std::string> Vault::Pki::readUnifiedCrlDer() const {
  return HttpConsumer::get(client_, getUrl(Path{"unified-crl"}));
}

std::optional<std::string> Vault::Pki::readUnifiedCrlPem() const {
  return HttpConsumer::get(client_, getUrl(Path{"unified-crl/pem"}));
}

std::optional<std::string> Vault::Pki::readUnifiedDeltaCrl() const {
  return HttpConsumer::get(client_, getUrl(Path{"cert/unified-delta-crl"}));
}

std::optional<std::string> Vault::Pki::readUnifiedDeltaCrlDer() const {
  return HttpConsumer::get(client_, getUrl(Path{"unified-crl/delta"}));
}

std::optional<std::string> Vault::Pki::readUnifiedDeltaCrlPem() const {
  return HttpConsumer::get(client_, getUrl(Path{"unified-crl/delta/pem"}));
}

std::optional<std::string>
Vault::Pki::readIssuerUnifiedCrl(const Path &ref) const {
  return HttpConsumer::get(client_,
                           getUrl(Path{"issuer/" + ref + "/unified-crl"}));
}

std::optional<std::string>
Vault::Pki::readIssuerUnifiedCrlDer(const Path &ref) const {
  return HttpConsumer::get(client_,
                           getUrl(Path{"issuer/" + ref + "/unified-crl/der"}));
}

std::optional<std::string>
Vault::Pki::readIssuerUnifiedCrlPem(const Path &ref) const {
  return HttpConsumer::get(client_,
                           getUrl(Path{"issuer/" + ref + "/unified-crl/pem"}));
}

std::optional<std::string>
Vault::Pki::readIssuerUnifiedDeltaCrl(const Path &ref) const {
  return HttpConsumer::get(
      client_, getUrl(Path{"issuer/" + ref + "/unified-crl/delta"}));
}

std::optional<std::string>
Vault::Pki::readIssuerUnifiedDeltaCrlDer(const Path &ref) const {
  return HttpConsumer::get(
      client_, getUrl(Path{"issuer/" + ref + "/unified-crl/delta/der"}));
}

std::optional<std::string>
Vault::Pki::readIssuerUnifiedDeltaCrlPem(const Path &ref) const {
  return HttpConsumer::get(
      client_, getUrl(Path{"issuer/" + ref + "/unified-crl/delta/pem"}));
}

std::optional<std::string>
Vault::Pki::issueWithExternalPolicy(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"external-policy/issue"}),
                            parameters);
}

std::optional<std::string>
Vault::Pki::issueWithExternalPolicy(const Path &policy,
                                    const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"external-policy/issue/" + policy}), parameters);
}

std::optional<std::string>
Vault::Pki::signWithExternalPolicy(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"external-policy/sign"}),
                            parameters);
}

std::optional<std::string>
Vault::Pki::signWithExternalPolicy(const Path &policy,
                                   const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"external-policy/sign/" + policy}), parameters);
}

std::optional<std::string> Vault::Pki::signIntermediateWithExternalPolicy(
    const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"external-policy/sign-intermediate"}), parameters);
}

std::optional<std::string> Vault::Pki::signIntermediateWithExternalPolicy(
    const Path &policy, const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"external-policy/sign-intermediate/" + policy}),
      parameters);
}

std::optional<std::string>
Vault::Pki::issueWithIssuerExternalPolicy(const Path &ref,
                                          const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"issuer/" + ref + "/external-policy/issue"}),
      parameters);
}

std::optional<std::string>
Vault::Pki::issueWithIssuerExternalPolicy(const Path &ref, const Path &policy,
                                          const Parameters &parameters) const {
  return HttpConsumer::post(
      client_,
      getUrl(Path{"issuer/" + ref + "/external-policy/issue/" + policy}),
      parameters);
}

std::optional<std::string>
Vault::Pki::signWithIssuerExternalPolicy(const Path &ref,
                                         const Parameters &parameters) const {
  return HttpConsumer::post(
      client_, getUrl(Path{"issuer/" + ref + "/external-policy/sign"}),
      parameters);
}

std::optional<std::string>
Vault::Pki::signWithIssuerExternalPolicy(const Path &ref, const Path &policy,
                                         const Parameters &parameters) const {
  return HttpConsumer::post(
      client_,
      getUrl(Path{"issuer/" + ref + "/external-policy/sign/" + policy}),
      parameters);
}

std::optional<std::string> Vault::Pki::signIntermediateWithIssuerExternalPolicy(
    const Path &ref, const Parameters &parameters) const {
  return HttpConsumer::post(
      client_,
      getUrl(Path{"issuer/" + ref + "/external-policy/sign-intermediate"}),
      parameters);
}

std::optional<std::string> Vault::Pki::signIntermediateWithIssuerExternalPolicy(
    const Path &ref, const Path &policy, const Parameters &parameters) const {
  return HttpConsumer::post(
      client_,
      getUrl(Path{"issuer/" + ref + "/external-policy/sign-intermediate/" +
                  policy}),
      parameters);
}

std::optional<std::string> Vault::Pki::readEstConfiguration() const {
  return HttpConsumer::get(client_, getUrl(Path{"config/est"}));
}

std::optional<std::string>
Vault::Pki::configureEst(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"config/est"}), parameters);
}

std::optional<std::string> Vault::Pki::readCmpConfiguration() const {
  return HttpConsumer::get(client_, getUrl(Path{"config/cmp"}));
}

std::optional<std::string>
Vault::Pki::configureCmp(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"config/cmp"}), parameters);
}

std::optional<std::string> Vault::Pki::readScepConfiguration() const {
  return HttpConsumer::get(client_, getUrl(Path{"config/scep"}));
}

std::optional<std::string>
Vault::Pki::configureScep(const Parameters &parameters) const {
  return HttpConsumer::post(client_, getUrl(Path{"config/scep"}), parameters);
}
