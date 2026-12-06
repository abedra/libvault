# libvault

![CMake](https://github.com/abedra/libvault/workflows/CMake/badge.svg)
[![Version](https://img.shields.io/badge/version-0.65.1-4a8fff)](https://img.shields.io/badge/version-0.65.1-4a8fff)

A C++ library for [Hashicorp Vault](https://www.vaultproject.io/)

## C++ 17

This project assumes a C++ 17 capable compiler. This includes GCC 8 or higher,
and clang 3.8 or higher. Support for lower standards versions of C++ will not
be accepted due to inconsistent implementations of optional.

## Upgrading to 1.0

libvault 1.0 removes the methods that are marked `[[deprecated]]` in 0.x.
[UPGRADING.md](UPGRADING.md) lists each one with its replacement, all of which
are available now.

## Dependencies

* cURL
* Catch2 (test only)

## Usage

The following example shows both a secret put and get. The most common scenario
is get for most applications and the put will happen outside of the application
by another process. Additional examples are located in the [example](example)
directory.

```cpp
#include <iostream>
#include <libvault/VaultClient.h>

int main(void)
{
  Vault::HttpErrorCallback httpErrorCallback = [&](std::string err) {
    std::cout << err << std::endl;
  };

  Vault::AppRoleStrategy authStrategy{
    Vault::RoleId{"<role_id>"},
    Vault::SecretId{"<secret_id>"}
  };

  Vault::Config config = Vault::ConfigBuilder().build();
  Vault::Client vaultClient{config, authStrategy, httpErrorCallback};
  Vault::SecretMount mount{"/test"};
  Vault::KeyValue kv{vaultClient, mount};
  Vault::Path key{"hello"};
  Vault::Parameters parameters(
    {
      {"foo","world"},
      {"baz","quux"},
      {"something", "something else"},
    }
  );
  
  kv.create(key, parameters);

  std::cout << kv.read(key).value() << std::endl;
}
```

## Post-Quantum Cryptography

**TLS.** Vault offers a hybrid post-quantum key exchange (`X25519MLKEM768`) by
default, and libvault uses it whenever the libcurl it is linked against
supports it (with OpenSSL, 3.5 or later). Otherwise the connection quietly
falls back to a classical key exchange. To refuse that fallback, require the
post-quantum group:

```cpp
auto config = Vault::ConfigBuilder()
                  .withTlsKeyExchangeGroups(
                      Vault::TlsKeyExchangeGroups::POST_QUANTUM)
                  .build();
```

Requests then fail unless the connection uses `X25519MLKEM768`.
`withTlsKeyExchangeGroups` takes any colon-separated list of groups your TLS
library knows.

**PKI.** Vault 2.2.0 and later issue ML-DSA certificates in every edition. Pass
`{"key_type", "ml-dsa"}` and a `{"parameter_set", "ml-dsa-65"}` (or `44`, `87`)
when generating a root or intermediate, or in a role.

**Transit.** ML-DSA, SLH-DSA and hybrid signing keys need Vault Enterprise.
Create them with `Transit::createKey` and the `type` and `parameter_set` (and,
for hybrid keys, `hybrid_key_type_pqc` and `hybrid_key_type_ec`) parameters,
and use the `Transit::sign(key, parameters)` and `verify(key, parameters)`
overloads, which leave the hash algorithm out of the request.

## JSON Serialization

This project uses [nlohmann/json](https://github.com/nlohmann/json) internally
but does not expose it. This project makes no assumptions about serialization
and returns `std:string` values that can be serialized by the tooling of your
choice. Should you choose to use
[nlohmann/json](https://github.com/nlohmann/json) you can add the `json.hpp`
file to your project. This project's integration tests have multiple examples
of how to use it.

## Feature Support

The following tables show support for each of the secret backends, auth
methods, and system endpoints. Together they cover Vault's documented HTTP
API, and the unit tests check every endpoint's method and URL against Vault's
API documentation. The "Integration Tested" column shows which ones also run
against a real Vault server: "Partial" means some of the endpoints do. Feel
free to file an issue or submit a pull request if you find something missing.

| Secret Backend   | Implemented | Integration Tested |
|------------------|-------------|--------------------|
| Active Directory | Yes         | Partial            |
| Ali Cloud        | Yes         | Partial            |
| AWS              | Yes         | Partial            |
| Azure            | Yes         | Partial            |
| Consul           | Yes         | Partial            |
| Cubbyhole        | Yes         | Yes                |
| Cassandra        | Yes         | No                 |
| Couchbase        | Yes         | No                 |
| Elasticsearch    | Yes         | No                 |
| Influxdb         | Yes         | No                 |
| HanaDB           | Yes         | No                 |
| MongoDB          | Yes         | No                 |
| MongoDB Atlas    | Yes         | Partial            |
| MSSQL            | Yes         | No                 |
| MySQL/MariaDB    | Yes         | No                 |
| Oracle           | Yes         | No                 |
| PostgreSQL       | Yes         | Partial            |
| Redshift         | Yes         | No                 |
| Google Cloud     | Yes         | Partial            |
| Google Cloud KMS | Yes         | Partial            |
| Key Management   | Yes         | No*                |
| KMIP             | Yes         | No*                |
| Key/Value V1     | Yes         | Yes                |
| Key/Value V2     | Yes         | Yes                |
| Identity         | Yes         | Yes                |
| Kubernetes       | Yes         | Partial            |
| Nomad            | Yes         | Partial            |
| OpenLDAP         | Yes         | Partial            |
| PKI              | Yes         | Partial            |
| RabbitMQ         | Yes         | Yes                |
| SSH              | Yes         | Yes                |
| Terraform Cloud  | Yes         | Partial            |
| TOTP             | Yes         | Yes                |
| Transform        | Yes         | No*                |
| Transit          | Yes         | Partial            |

The database rows (Cassandra through Redshift) all use `Vault::Database`, which
works with any database plugin, including ones not listed such as Redis and
Snowflake.

\* Requires Vault Enterprise, so the open-source dev server can't test it. See
[Vault Enterprise tests](#vault-enterprise-tests).

Every secrets engine class takes an optional `Vault::SecretMount` for engines
mounted somewhere other than their default path:

```cpp
Vault::Transit transit(vaultClient, Vault::SecretMount{"team-a/transit"});
```

| Auth Method       | Implemented | Integration Tested |
|-------------------|-------------|--------------------|
| AliCloud          | Yes         | Partial            |
| AppRole           | Yes         | Yes                |
| AWS               | Yes         | Partial            |
| Azure             | Yes         | Partial            |
| Cloud Foundry     | Yes         | Partial            |
| GitHub            | Yes         | Partial            |
| Google Cloud      | Yes         | Partial            |
| JWT/OIDC          | Yes         | Partial            |
| Kerberos          | Yes         | Partial            |
| Kubernetes        | Yes         | Partial            |
| LDAP              | Yes         | Yes                |
| OCI               | Yes         | Partial            |
| Okta              | Yes         | Partial            |
| RADIUS            | Yes         | Partial            |
| SAML              | Yes         | No*                |
| TLS Certificate   | Yes         | Yes                |
| Tokens            | Yes         | Yes                |
| Username/Password | Yes         | Yes                |

\* Requires Vault Enterprise, so the open-source dev server can't test it. See
[Vault Enterprise tests](#vault-enterprise-tests).

Every auth method class, and the AppRole, JWT, LDAP and TLS login
strategies, take an optional `Vault::Path` for a method enabled somewhere
other than its default path:

```cpp
Vault::LdapStrategy strategy{"user", "password", Vault::Path{"corp-ldap"}};
```

| System Backend              | Implemented | Integration Tested |
|-----------------------------|-------------|--------------------|
| /sys/health                 | Yes         | Yes                |
| /sys/leader                 | Yes         | Yes                |
| /sys/auth                   | Yes         | Yes                |
| /sys/wrapping               | Yes         | Yes                |
| /sys/audit                  | Yes         | Yes                |
| /sys/audit-hash             | Yes         | Yes                |
| /sys/capabilities           | Yes         | Yes                |
| /sys/capabilities-accessor  | Yes         | Yes                |
| /sys/capabilities-self      | Yes         | Yes                |
| /sys/config/auditing        | Yes         | Yes                |
| /sys/config/control-group   | Yes         | No*                |
| /sys/config/cors            | Yes         | Yes                |
| /sys/config/state           | Yes         | Yes                |
| /sys/config/ui              | Yes         | Yes                |
| /sys/control-group          | Yes         | No*                |
| /sys/host-info              | Yes         | Yes                |
| /sys/init                   | Yes         | Yes                |
| /sys/internal/counters      | Yes         | Partial            |
| /sys/plugins/reload/backend | Yes         | No                 |
| /sys/internal/ui/mounts     | Yes         | Yes                |
| /sys/key-status             | Yes         | Yes                |
| /sys/leases                 | Yes         | Yes                |
| /sys/license                | Deprecated  | No                 |
| /sys/metrics                | Yes         | Yes                |
| /sys/mounts                 | Yes         | Yes                |
| /sys/remount                | Yes         | Yes                |
| /sys/rotate                 | Yes         | Yes                |
| /sys/seal                   | Yes         | No                 |
| /sys/seal-status            | Yes         | Yes                |
| /sys/step-down              | Yes         | No                 |
| /sys/unseal                 | Yes         | No                 |
| /sys/mfa                    | Yes         | No*                |
| /sys/namespaces             | Yes         | No*                |
| /sys/generate-root          | Yes         | Partial            |
| /sys/internal/specs/openapi | Yes         | Yes                |
| /sys/plugins/catalog        | Yes         | Partial            |
| /sys/policy                 | Yes         | Yes                |
| /sys/policies               | Yes         | Partial*           |
| /sys/pprof                  | Yes         | Partial            |
| /sys/raw                    | Yes         | No                 |
| /sys/sealwrap/rewrap        | Yes         | No*                |
| /sys/tools                  | Yes         | Yes                |
| /sys/rekey                  | Yes         | Partial            |
| /sys/rekey-recovery-key     | Yes         | No                 |
| /sys/replication            | Yes         | No*                |
| /sys/storage/raft           | Yes         | No                 |
| /sys/config/reload          | Yes         | No*                |
| /sys/experiments            | Yes         | Yes                |
| /sys/ha-status              | Yes         | Yes                |
| /sys/in-flight-req          | Yes         | Yes                |
| /sys/internal/counters/activity | Yes     | Yes                |
| /sys/internal/ui/resultant-acl | Yes      | Yes                |
| /sys/locked-users           | Yes         | Yes                |
| /sys/loggers                | Yes         | Yes                |
| /sys/managed-keys           | Yes         | No*                |
| /sys/plugins/runtimes/catalog | Yes       | Yes                |
| /sys/policies/password      | Yes         | Yes                |
| /sys/quotas                 | Yes         | Partial*           |
| /sys/seal-backend-status    | Yes         | Yes                |
| /sys/sync                   | Yes         | No*                |
| /sys/version-history        | Yes         | Yes                |
| /sys/monitor                | Yes         | Yes                |
| /sys/activation-flags       | Yes         | Partial*           |
| /sys/config/group-policy-application | Yes | No*               |
| /sys/config/oauth-resource-server | Yes   | No*                |
| /sys/oauth-resource-server  | Yes         | No*                |
| /sys/config/ui/custom-messages | Yes      | No*                |
| /sys/config/ui/login/default-auth | Yes   | No*                |
| /sys/decode-token           | Yes         | Yes                |
| /sys/generate-recovery-token | Yes        | No                 |
| /sys/internal/ui/*-messages | Yes         | Yes                |
| /sys/internal/ui/default-auth-methods | Yes | No*              |
| /sys/internal/ui/feature-flags | Yes      | Yes                |
| /sys/internal/ui/namespaces | Yes         | Yes                |
| /sys/license/status         | Yes         | No*                |
| /sys/plugins/pins           | Yes         | Partial            |
| /sys/plugins/reload         | Yes         | No                 |
| /sys/policies/rotation      | Yes         | No*                |
| /sys/rotate/config          | Yes         | Yes                |
| /sys/rotation/orphans       | Yes         | No*                |
| /sys/utilization-report     | Yes         | No*                |
| /sys/well-known             | Yes         | No                 |

\* Requires Vault Enterprise in whole or in part (for example, RGP and EGP
policies, or lease count quotas), so the open-source dev server can't test it.
See [Vault Enterprise tests](#vault-enterprise-tests).

`/sys/license` was removed in Vault 1.11. `Sys::License::read` and `install`
are deprecated and will be removed in libvault 1.0; use `/sys/license/status`.

## Compile and Install

This project uses [CMake](https://cmake.org/). To build the library run the
following commands from the project root:

```sh
mkdir build
cd build
cmake ../
make
```

### Compile Options

The following custom options can be provided to CMake to control your build:

* `LIBVAULT_BUILD_TESTS [ON|OFF]` - Build the unit tests. Defaults to `ON` when
  libvault is the top-level project and `OFF` when it is added with
  `add_subdirectory` or `FetchContent`.
* `LIBVAULT_BUILD_INTEGRATION_TESTS [ON|OFF]` - `[Default OFF]` Build the
  integration tests (requires a configured, running Vault)
* `LIBVAULT_BUILD_ENTERPRISE_TESTS [ON|OFF]` - `[Default OFF]` Build the
  integration tests that need Vault Enterprise (see
  [Vault Enterprise tests](#vault-enterprise-tests))
* `LIBVAULT_ENABLE_COVERAGE [ON|OFF]` - `[Default OFF]` Enable gcov code coverage
* `LIBVAULT_INSTALL [ON|OFF]` - Generate install targets. Defaults to `ON` when
  libvault is the top-level project and `OFF` otherwise.
* `BUILD_SHARED_LIBS [ON|OFF]` - `[Default ON]` Build a shared library

libcurl is required and is always linked. The older option names
(`ENABLE_TEST`, `ENABLE_INTEGRATION_TEST`, `ENABLE_COVERAGE`, `INSTALL`) still
work but are deprecated, and `LINK_CURL` is ignored.

### Using libvault

After installing, use it from CMake:

```cmake
find_package(libvault REQUIRED)
target_link_libraries(your_target PRIVATE libvault::vault)
```

or with pkg-config:

```sh
c++ -std=c++17 main.cpp $(pkg-config --cflags --libs vault)
```

Either way, include the header as `#include <libvault/VaultClient.h>`.

libvault can also be built as part of your project with `add_subdirectory` or
`FetchContent`, linking the same `libvault::vault` target. In that case the
header is included as `#include <VaultClient.h>`.

## Local Development

This project uses a standard C++ development with CMake environment. Code is
formatted with `clang-format` using the checked-in `.clang-format`, and CI
checks it. To keep the formatting commit out of `git blame`:

```shell script
git config blame.ignoreRevsFile .git-blame-ignore-revs
```

The integration tests need a running, configured instance of Vault, plus the
services the tests use: Postgres, RabbitMQ, OpenLDAP, and a second Vault that
serves TLS on port 8220 for the TLS client tests.

### Vault Setup

**Note: this requires docker**

Start the services and configure Vault:

```shell script
cd docker && docker compose up
# In another terminal, from the project root
script/bootstrap
```

`script/bootstrap` configures Vault and writes the credentials the tests need
to `.env`. Then build and run the integration tests:

```shell script
. ./.env
cmake -S . -B build -DLIBVAULT_BUILD_INTEGRATION_TESTS=ON
cmake --build build
cd build && ctest
```

### Vault Enterprise tests

A few features, such as post-quantum signing in Transit, need Vault
Enterprise. Their tests are off by default and run against a separate
Enterprise instance on port 8210, which needs a license:

```shell script
VAULT_LICENSE=... docker compose -f docker/docker-compose.yml --profile enterprise up -d --wait vault-enterprise
cmake -S . -B build -DLIBVAULT_BUILD_ENTERPRISE_TESTS=ON
cmake --build build
cd build && ctest -R '^Enterprise:'
```

`VAULT_ENTERPRISE_HOST`, `VAULT_ENTERPRISE_PORT` and `VAULT_ENTERPRISE_TOKEN`
point the tests at another Enterprise Vault. Note that they recreate its
`transit` mount. In CI, the `enterprise tests` job runs only when the
repository variable `LIBVAULT_ENTERPRISE_TESTS` is `true` and the
`VAULT_LICENSE` secret is set.

### Examples

The programs in [example](example) are built with
`-DLIBVAULT_BUILD_EXAMPLES=ON`. They expect the Vault setup above and
`VAULT_ROOT_TOKEN` from `.env`:

```shell script
. ./.env
cmake -S . -B build -DLIBVAULT_BUILD_EXAMPLES=ON
cmake --build build
build/example/key_value
```

The `jwt` example needs OpenSSL and reads `public.pem` and `private.pem` from
the current directory. Create them with:

```shell script
openssl genrsa -out private.pem 2048
openssl rsa -pubout -in private.pem -out public.pem
```

The `postgres` example needs libpqxx. Examples whose dependencies are missing
are skipped.

This setup does not demonstrate a production worthy configuration and should
only be used for reference or inside of this project. For your production
Vault setup please consult the HashiCorp Vault best practices.
