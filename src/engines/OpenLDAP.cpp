#include "VaultClient.h"
#include "support/Mount.h"
#include "support/Query.h"

std::optional<std::string>
Vault::OpenLDAP::configure(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"config"}), parameters);
}

std::optional<std::string> Vault::OpenLDAP::readConfiguration() {
  return HttpConsumer::get(client_, getUrl(Path{"config"}));
}

std::optional<std::string> Vault::OpenLDAP::deleteConfiguration() {
  return HttpConsumer::del(client_, getUrl(Path{"config"}));
}

std::optional<std::string> Vault::OpenLDAP::listStaticRoles() {
  return HttpConsumer::list(client_, getUrl(Path{"static-role"}));
}

std::optional<std::string> Vault::OpenLDAP::readStaticRole(const Path &path) {
  return HttpConsumer::get(client_, getUrl(Path{"static-role/" + path}));
}

std::optional<std::string>
Vault::OpenLDAP::createStaticRole(const Path &path,
                                  const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"static-role/" + path}),
                            parameters);
}

std::optional<std::string> Vault::OpenLDAP::deleteStaticRole(const Path &path) {
  return HttpConsumer::del(client_, getUrl(Path{"static-role/" + path}));
}

std::optional<std::string>
Vault::OpenLDAP::getStaticRolePassword(const Path &path) {
  return HttpConsumer::get(client_, getUrl(Path{"static-cred/" + path}));
}

std::optional<std::string>
Vault::OpenLDAP::rotateStaticRolePassword(const Path &path) {
  return HttpConsumer::post(client_, getUrl(Path{"rotate-role/" + path}),
                            Parameters{});
}

std::optional<std::string> Vault::OpenLDAP::rotateRootPassword() {
  return HttpConsumer::post(client_, getUrl(Path{"rotate-root"}), Parameters{});
}

Vault::Url Vault::OpenLDAP::getUrl(const Path &path) {
  return client_.getUrl(helpers::mount_url(mount_), path);
}

std::optional<std::string>
Vault::OpenLDAP::updateStaticRole(const Path &name,
                                  const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"static-role/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::OpenLDAP::createRole(const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"role/" + name}), parameters);
}

std::optional<std::string>
Vault::OpenLDAP::updateRole(const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"role/" + name}), parameters);
}

std::optional<std::string> Vault::OpenLDAP::readRole(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"role/" + name}));
}

std::optional<std::string> Vault::OpenLDAP::listRoles() {
  return HttpConsumer::list(client_, getUrl(Path{"role"}));
}

std::optional<std::string> Vault::OpenLDAP::deleteRole(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"role/" + name}));
}

std::optional<std::string>
Vault::OpenLDAP::generateCredentials(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"creds/" + name}));
}

std::optional<std::string> Vault::OpenLDAP::listLibrarySets() {
  return HttpConsumer::list(client_, getUrl(Path{"library"}));
}

std::optional<std::string>
Vault::OpenLDAP::createLibrarySet(const Path &name,
                                  const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"library/" + name}),
                            parameters);
}

std::optional<std::string>
Vault::OpenLDAP::updateLibrarySet(const Path &name,
                                  const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"library/" + name}),
                            parameters);
}

std::optional<std::string> Vault::OpenLDAP::readLibrarySet(const Path &name) {
  return HttpConsumer::get(client_, getUrl(Path{"library/" + name}));
}

std::optional<std::string> Vault::OpenLDAP::deleteLibrarySet(const Path &name) {
  return HttpConsumer::del(client_, getUrl(Path{"library/" + name}));
}

std::optional<std::string>
Vault::OpenLDAP::checkOut(const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"library/" + name + "/check-out"}), parameters);
}

std::optional<std::string>
Vault::OpenLDAP::checkIn(const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"library/" + name + "/check-in"}), parameters);
}

std::optional<std::string>
Vault::OpenLDAP::manageCheckIn(const Path &name, const Parameters &parameters) {
  return HttpConsumer::post(
      client_, getUrl(Path{"library/manage/" + name + "/check-in"}),
      parameters);
}

std::optional<std::string>
Vault::OpenLDAP::readLibrarySetStatus(const Path &name) {
  return HttpConsumer::get(client_,
                           getUrl(Path{"library/" + name + "/status"}));
}

std::optional<std::string> Vault::OpenLDAP::unlockStaticRole(const Path &name) {
  return HttpConsumer::put(
      client_, getUrl(Path{"static-role/" + name + "/unlock"}), Parameters{});
}

std::optional<std::string>
Vault::OpenLDAP::readStaticMigration(const Parameters &query) {
  return HttpConsumer::get(
      client_, helpers::with_query(getUrl(Path{"static-migration"}), query));
}

std::optional<std::string>
Vault::OpenLDAP::startStaticMigration(const Parameters &parameters) {
  return HttpConsumer::post(client_, getUrl(Path{"static-migration"}),
                            parameters);
}

std::optional<std::string> Vault::OpenLDAP::stopStaticMigration() {
  return HttpConsumer::post(client_, getUrl(Path{"static-migration/stop"}),
                            Parameters{});
}

std::optional<std::string> Vault::OpenLDAP::runHealthCheck() {
  return HttpConsumer::post(client_, getUrl(Path{"config/health-check/exec"}),
                            Parameters{});
}

std::optional<std::string> Vault::OpenLDAP::readLastHealthCheck() {
  return HttpConsumer::get(client_, getUrl(Path{"config/health-check/last"}));
}

std::optional<std::string>
Vault::OpenLDAP::runStaticRoleHealthCheck(const Path &name) {
  return HttpConsumer::post(
      client_, getUrl(Path{"static-role/" + name + "/health-check/exec"}),
      Parameters{});
}

std::optional<std::string>
Vault::OpenLDAP::readLastStaticRoleHealthCheck(const Path &name) {
  return HttpConsumer::get(
      client_, getUrl(Path{"static-role/" + name + "/health-check/last"}));
}
