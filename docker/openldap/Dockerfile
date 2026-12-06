# OpenLDAP for the integration tests, from Debian's slapd package.
#
# The package's setup creates the dc=libvault,dc=test directory with the admin
# cn=admin,dc=libvault,dc=test, and its access rules let a user change their
# own password, which the root rotation tests rely on.
FROM debian:trixie-slim

RUN printf '%s\n' \
      'slapd slapd/no_configuration boolean false' \
      'slapd slapd/domain string libvault.test' \
      'slapd shared/organization string libvault' \
      'slapd slapd/password1 password admin' \
      'slapd slapd/password2 password admin' \
      | debconf-set-selections \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      slapd ldap-utils \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -o openldap -g openldap /run/slapd

EXPOSE 389

# The init script would make /run/slapd for the pid file.
# -d keeps slapd in the foreground; stats logs each connection and operation.
CMD ["slapd", "-h", "ldap:///", "-u", "openldap", "-g", "openldap", "-d", "stats"]
