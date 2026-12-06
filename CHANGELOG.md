# Changelog

Notable changes to libvault. Earlier releases are described by their
[GitHub releases](https://github.com/abedra/libvault/releases) and the git
history.

## [Unreleased]

## [1.0.0] - 2026-12-06

### Removed

- Every method 0.x marked `[[deprecated]]`, except
  `GoogleCloud::Secrets::generateSecretToken` and `generateSecretKey`:
  - Overloads taking an argument Vault ignores: the `Sys::Cors` methods taking
    a path, the `Sys::Mfa` `del` overloads taking parameters,
    `Identity::Entity::listByName(path)`, `Identity::Group::listByName(path)`
    and `Identity::IdentityTokens::introspectSignedIdToken(path, parameters)`.
  - Methods whose request was incomplete: `AppRole::tidy(role)`,
    `JwtOidc::oidcCallback()` and `Kmip::lookupCredential(scope, role)`.
  - Methods for endpoints Vault removed: `Sys::License::read` and `install`,
    `Sys::Counters::requests` and `tokens`, and `SSH::createKey`, `updateKey`
    and `deleteKey`.
  - `AWS::Auth::crateRole` and the whitelist and blacklist methods.

  [UPGRADING.md](UPGRADING.md) lists the replacement for each.
- The 0.x CMake option names `ENABLE_TEST`, `ENABLE_INTEGRATION_TEST`,
  `ENABLE_COVERAGE`, `INSTALL` and `LINK_CURL`. Setting one now stops CMake
  with an error naming its replacement.

### Fixed

- `Sys::Auditing` sent every request to `/v1/sys/config/auditingrequest-headers`,
  without the slash, so listing, reading, creating, updating and deleting
  audited request headers all failed with a 404.

### Changed

- The soname carries only the major version, `libvault.so.1`, since from 1.0
  only a major release may break the ABI. 0.x used the major and minor
  version, such as `libvault.so.0.65`. Programs built against 0.x must be
  rebuilt.
- `GoogleCloud::Secrets::generateSecretToken` and `generateSecretKey` stay in
  1.0: Vault has deprecated `gcp/token/:roleset` and `gcp/key/:roleset` but
  still serves them. They will be removed after Vault removes the endpoints.
  `UPGRADING.md` lists them under "Methods that stay".
- The integration tests cover far more of the API: 97 test cases, up from 38,
  run against the dev server, including JWT login with Vault's own identity
  tokens, database static roles, lease management and Transit key import.
  New docker compose services add an OpenLDAP directory, for LDAP auth,
  `LdapStrategy` and the OpenLDAP engine's static roles, library sets and
  root rotation, and a TLS-serving Vault, for certificate login with
  `TlsStrategy` and the client's CA bundle, verification, key exchange group
  and timeout settings. The
  unit tests now check the method and URL of every endpoint, including the
  classes that predate the endpoint tables.

## [0.65.1] - 2026-12-06

### Added

- `UPGRADING.md`, a guide to the methods and CMake options that 1.0 removes
  and what replaces each one. Every replacement is available in this release.

### Changed

- The integration tests run against Postgres 19. A local Postgres 18 container
  will not start on the new image; recreate it with
  `docker compose up -d --renew-anon-volumes postgres` (its data is test data).

## [0.65.0] - 2026-12-06

### Breaking

- The ABI changes: `HttpClient` has new virtual functions, and the secrets
  engine and auth method classes and the LDAP and TLS strategies hold their
  mount. The soname is now `libvault.so.0.65`, so programs built against an
  earlier release must be rebuilt.
- `KeyValue::create` and `update` on a KV v1 mount sent the secret wrapped in
  `{"data": ...}`, so Vault stored a single key named `data` holding it. They
  now send the secret as the body, as KV v1 expects. Secrets libvault wrote to
  a v1 mount before this release are still nested under `data` when read, and
  other clients (such as the `vault` CLI) see them that way. KV v2 is
  unaffected.

### Added

- The rest of the `/sys` API:
  - `Sys::Rekey` and `Sys::RekeyRecoveryKey` (`/sys/rekey`,
    `/sys/rekey-recovery-key`).
  - `Sys::Raft` (`/sys/storage/raft`), including autopilot, automated
    snapshots and loaded snapshots. Snapshots are returned and taken as
    binary strings.
  - `Sys::Replication`, with `Replication::Dr` and `Replication::Performance`.
  - `Sys::Quotas` (rate limit and lease count quotas, `/sys/quotas/config`).
  - `Sys::Loggers`, `Sys::LockedUsers`, `Sys::PluginRuntimes`,
    `Sys::ManagedKeys`, `Sys::Sync` (secrets sync) and
    `Sys::Policies::Password`.
  - `Sys::Counters` gains the activity log (`activity`, `activityMonthly`,
    `activityCumulative`, `exportActivity`) and its configuration.
  - `Sys::haStatus`, `versionHistory`, `sealBackendStatus`,
    `inFlightRequests`, `experiments`, `resultantAcl` and `reload`.
  - `Sys::monitor`, which streams Vault's log to a callback until the
    callback returns false.
  - `Sys::GenerateRecoveryToken`, `Sys::PluginPins`,
    `Sys::Policies::Rotation`, `Sys::CustomMessages`, `Sys::DefaultAuth` and
    `Sys::OAuthResourceServer`.
  - `Sys::License::status` (`/sys/license/status`).
  - `Sys::reloadPlugin(type, name, parameters)`, `decodeToken`,
    `readRotationConfiguration`, `configureRotation`, `rotationOrphans`,
    `utilizationReport`, `listWellKnown`, `readWellKnown`,
    `activationFlags`, `activateFeature`, `readGroupPolicyApplication`,
    `configureGroupPolicyApplication`, and the `ui*` reads of
    `/sys/internal/ui`.
  - `Sys::Plugins::read` and `del` take a version as a query parameter, and
    `Sys::UI::read` takes `multivalue`.
- Secrets engines:
  - Every engine class takes an optional `SecretMount`, for engines mounted
    away from their default path. Leading and trailing slashes are ignored.
  - New `KubernetesSecrets`, `TerraformCloud`, `KeyManagement` (Enterprise),
    `Identity::Mfa` (login MFA methods and enforcements) and
    `Identity::OidcProvider` (providers, scopes, clients and assignments).
  - `KeyValue::patch`, `patchMetadata` and `readSubkeys` (KV v2).
  - PKI: multi-issuer and key management (`issuers`, `issuer/:ref`, `keys`,
    `key/:ref`, generate, import, rotate and cross-sign), DER and PEM reads
    of certificates and CRLs, delta CRLs, the cluster, issuers, keys,
    auto-tidy and ACME configuration, `tidy-status`, `tidy-cancel`,
    `patchRole`, `revokeWithKey`, EAB tokens and ACME accounts, and the
    Enterprise unified CRLs, certificate metadata, key export, external
    policy, EST, CMP and SCEP endpoints.
  - Transit: key import, CSRs and certificates, the wrapping key, BYOK
    export, `config/keys`, data and derived keys, random bytes by source,
    `hash`, `hmac` and `restore` with the algorithm or name in the body, and
    the Enterprise CMAC, algorithm rotation and key version reads.
  - Transform: token lookup and deletion, rewrap, decode with a format, the
    wrapping key, FPE and tokenization imports, tokenization snapshots,
    restores and decoded export, and tokenization keys.
  - AWS static roles and `generateCredentials` with parameters; Azure role
    reads and deletes, `rotateRoot`, `rotateRole` and Enterprise static
    roles; Google Cloud static and impersonated accounts and roleset tokens
    and keys; `GoogleCloudKms::readPublicKey`.
  - OpenLDAP dynamic roles, library sets with check-out and check-in, and
    the Enterprise static role unlock, migration and health checks.
  - KMIP CAs, listeners, templates, `deleteScope` with `force`, and
    `lookupCredential` with a query.
  - SSH `readCAConfiguration`, `issue` and `tidyDynamicKeys`;
    `AliCloud::Secrets::deleteConfig`; `Consul::readConfiguration`;
    `Database::reloadPlugin`; `MongoDBAtlas::readConfiguration`;
    `Nomad::deleteAccessConfiguration`; `RabbitMq::readLeaseConfiguration`
    and `listRoles`; `ActiveDirectory::rotateRole`.
- Auth methods:
  - Every auth method class takes an optional mount `Path`, as `AppRole` and
    `JwtOidc` already did, and so do `LdapStrategy` and `TlsStrategy`.
    Leading and trailing slashes are ignored.
  - New `Saml` (Vault Enterprise).
  - `AppRole::tidySecretIds` and `readLocalSecretIds`.
  - AWS: the identity access list and role tag deny list, which replace the
    whitelist and blacklist, and `createRole`.
  - `JwtOidc::oidcCallback(query)` and `oidcFormPostCallback`.
  - GitHub `listTeamMappings`, `listUserMappings`, `deleteTeamMapping` and
    `deleteUserMapping`; `Okta::verify`; `Radius::readConfig`; `Tls::readConfig`
    and `listCrls`; `OCI::deleteConfig`; `rotateRoot` for Azure, Google Cloud
    and LDAP; `Tokens::revokeOAuth` (Enterprise); and `updateRole`,
    `updateUser` or `updateGroup` where Vault's create endpoint also updates.
- `HttpConsumer::patch` with a JSON producer.
- `HttpClient::patch`, a `HttpClient::del` that sends a body, and
  `HttpClient::stream` for responses read as they arrive, with matching
  `HttpConsumer` functions, and `HttpConsumer::postRaw` for bodies that are
  not JSON. These are new virtual functions, so `HttpClient`'s ABI changes.

### Deprecated

- `Sys::License::read` and `install`: Vault removed `/sys/license` in 1.11.
  Use `status`.
- `SSH::createKey`, `updateKey` and `deleteKey`: Vault removed SSH dynamic
  keys in 1.13.
- `GoogleCloud::Secrets::generateSecretToken` and `generateSecretKey`: Vault
  deprecated `gcp/token/:roleset` and `gcp/key/:roleset`. Use
  `generateRolesetToken` and `generateRolesetKey`.
- `Kmip::lookupCredential(scope, role)`: Vault requires `serial_number`. Use
  the overload that takes a query.
- `AppRole::tidy(role)`: use `tidySecretIds`. It now tidies instead of
  creating a secret ID (see Fixed).
- `AWS::Auth::crateRole`, and the whitelist and blacklist methods: use
  `createRole` and the access list and deny list methods. Vault deprecated the
  old endpoints in 1.7.
- `JwtOidc::oidcCallback()`: the callback needs `state`, `code` and
  `client_nonce`. Use the overload that takes a query.
- `Sys::Counters::requests` and `tokens`: Vault no longer serves
  `/sys/internal/counters/requests` or `/sys/internal/counters/tokens`. Use
  the activity log (`activity`, `activityMonthly`).

### Fixed

- Secrets engine requests that went to the wrong path:
  - Every `SSH` and `AliCloud::Secrets` request was missing the slash after
    the mount (`/v1/sshroles/...`).
  - `KeyValue::del`, `destroy`, `undelete` and `readConfig` on the default
    mount went to `/v1secret/...`, and a mount given with a leading slash, as
    the README showed, produced `/v1//...` for every `KeyValue` and `Pki`
    request.
  - `AliCloud::Secrets::listRoles` listed `roles` instead of `role`.
  - `Nomad::configureLease` posted to `config/least`.
  - `OpenLDAP::listStaticRoles` sent a GET instead of a LIST, and
    `deleteStaticRole` was missing the slash after `static-role`.
  - `Kmip::signCsr` and `revokeCredential` were missing the slash before
    `credential`.
  - `Transform`'s FPE, masking and tokenization transformations used
    `transformation/<type>/` instead of `transformations/<type>/`, and its
    stores used `store/` instead of `stores/`.
- `Identity::Entity`, `Group`, `EntityAlias` and `GroupAlias::create`
  posted to a path ending in a slash (`identity/entity/`), which Vault
  refuses with a 400, so they always failed.
- Auth method requests that went to the wrong path:
  - `AppRole::tidy(role)` posted to `role/:name/secret-id`, which creates a
    secret ID, instead of `tidy/secret-id`.
  - `AppRole`'s `getRoleProperty`, `updateRoleProperty` and
    `deleteRoleProperty` joined the role and property without a slash unless
    the property started with one.
  - `Okta::login` posted to `login<username>`, missing the slash.
  - An `AppRole`, `JwtOidc`, `AppRoleStrategy` or `JwtStrategy` mount given
    with slashes produced `//` in the URL.
- `Sys::Plugins::list(type)` sent a GET, which Vault answers with 405. It now
  sends a LIST.
- Request bodies are sent with an explicit length, so a body holding NUL
  bytes is no longer cut short.
- `Identity::IdentityTokens::listNamedKeys` sent a DELETE to
  `identity/oidc/key` instead of a LIST, so it always failed.
- The README listed a Key Management secrets engine, which libvault does not
  implement, and listed MongoDB Atlas twice.

## [0.64.0] - 2026-12-03

### Breaking

- On Windows, a program that links the static library must define
  `LIBVAULT_STATIC`. CMake's `libvault::vault` target, the pkg-config file
  and the Conan package pass it automatically; set it yourself only when
  linking by hand.
- The soname now includes the minor version (`libvault.so.0.<minor>` rather
  than `libvault.so.0`), because 0.x minor releases may break the ABI. Programs
  built against an earlier release must be rebuilt. The CMake package likewise
  only matches the same minor version.
- CMake 3.21 or newer is required.
- `WrappedSecretAppRoleStrategy` now stores its token by value. Existing code
  still compiles but must be rebuilt.
- Build options are renamed: `ENABLE_TEST` → `LIBVAULT_BUILD_TESTS`,
  `ENABLE_INTEGRATION_TEST` → `LIBVAULT_BUILD_INTEGRATION_TESTS`,
  `ENABLE_COVERAGE` → `LIBVAULT_ENABLE_COVERAGE`, `INSTALL` →
  `LIBVAULT_INSTALL`. The old names still work with a deprecation warning.
  `LINK_CURL` is ignored: curl is always linked.
- When libvault is added with `add_subdirectory` or `FetchContent`, its tests
  and install rules are now off by default.
- Paths are now percent-encoded (see Fixed). A `Path` that was already
  percent-encoded by the caller is now encoded a second time: pass the raw
  path instead.

### Fixed

- With libvault built as a DLL on Windows, objects of its polymorphic
  classes constructed in the user's program (for example a `TokenStrategy`
  or `AppRoleStrategy`, or a copied strategy) crashed on their first
  virtual call, because the classes were not imported with
  `__declspec(dllimport)`. They are now. Static builds were not affected.
- `Ldap` could not be used: its constructor and methods were private.
- `Sys::Mfa::Duo`, `Okta`, `PingId` and `Totp` could not be used: they were
  declared in a private section.
- `Tiny`'s explicit conversion operator did not compile when used.
- Authentication, `Transit::decrypt` and `WrappedSecretAppRoleStrategy` threw
  JSON exceptions on an unexpected response body, which could make
  constructing a `Client` throw. They now return `std::nullopt`.
- `WrappedSecretAppRoleStrategy` kept a reference to its token, which dangled
  when it was constructed from a temporary.
- Request paths were not percent-encoded, so a secret or other path containing
  `?`, `#`, a space or similar was truncated or misrouted. Paths are now
  encoded, keeping `/` between segments.
- `..` segments in a path were resolved by curl before sending, so a path
  such as `../../sys/...` could escape its mount. Paths are now sent as built,
  and Vault rejects such requests.
- `CURLOPT_SSL_VERIFYHOST` is set to 2 instead of 1.
- Timeouts and the low-speed limit were passed to curl as `int64_t` where it
  reads a `long`, and the response code was read the same way, which goes
  wrong where `long` is 32 bits (Windows). Both now use `long`.
- `libvault.so` did not link libcurl unless `LINK_CURL` was set.
- The installed CMake package did not find its curl dependency, and
  `vault.pc` pointed at the configure-time prefix instead of the install
  location.

### Added

- `ConfigBuilder::withTlsKeyExchangeGroups` restricts the TLS key exchange.
  With `Vault::TlsKeyExchangeGroups::POST_QUANTUM`, requests fail unless the
  connection uses the hybrid post-quantum `X25519MLKEM768` key exchange,
  instead of quietly falling back to a classical one.
- `Transit::sign(key, parameters)` and `Transit::verify(key, parameters)`, which
  leave the hash algorithm out of the path, for keys that choose their own:
  Ed25519, and ML-DSA, SLH-DSA and hybrid keys (Vault Enterprise).
- Integration tests for ML-DSA certificates in PKI, and opt-in tests for
  post-quantum Transit signing against Vault Enterprise
  (`LIBVAULT_BUILD_ENTERPRISE_TESTS`, and a `--profile enterprise` service in
  the dev stack).
- `Client` can keep its own copy of its authentication strategy. Pass a
  temporary or `std::move` a strategy, e.g.
  `Vault::Client{config, Vault::AppRoleStrategy{roleId, secretId}}`, and the
  client stores it; each copy of the client gets its own copy. Passing a named
  strategy still refers to it, as before, and it must outlive the client.
  Previously, building a client from a local strategy inside a helper left the
  client referring to a destroyed object.
- `libvault::vault` alias target for `add_subdirectory` and `FetchContent`
  users.
- Static library and Windows DLL install destinations.

### Deprecated

These methods took arguments that Vault's API has no place for; the requests
were correct, but the arguments were silently ignored. Each has a replacement
without the argument, and the old forms will be removed in a future release.

- `Identity::Entity::listByName(path)` and `Identity::Group::listByName(path)`:
  use `listByName()`.
- `Identity::IdentityTokens::introspectSignedIdToken(path, parameters)`: use
  `introspectSignedIdToken(parameters)`.
- `Sys::Cors::read(path)`, `configure(path, parameters)` and `del(path)`: use
  `read()`, `configure(parameters)` and `del()`.
- `Sys::Mfa::Duo`, `Okta`, `PingId` and `Totp` `del(path, parameters)`: use
  `del(path)`.

### Changed

- The examples are built with CMake (`-DLIBVAULT_BUILD_EXAMPLES=ON`) instead
  of per-directory Makefiles that linked against an IDE build directory, and
  CI builds them.
- The library builds with `-Wall -Wextra -Wpedantic`.
- Tests use Catch2 v3.
- CI runs on Ubuntu 26.04 with GCC 13–16 and Clang 19–22, treats warnings as
  errors, checks formatting, and builds a consumer against the installed
  library with `find_package`, pkg-config and `add_subdirectory`. It also runs
  the unit tests under AddressSanitizer and UndefinedBehaviorSanitizer, and
  runs the integration tests, built with the same sanitizers, against the
  docker-compose services. A MinGW cross-compile checks that the library builds for
  Windows.
- The development Vault, Postgres and RabbitMQ images are pinned and have
  healthchecks, so `docker compose up --wait` returns once they are ready.
  `script/bootstrap` no longer needs a TTY or `ansifilter`.

[Unreleased]: https://github.com/abedra/libvault/compare/1.0.0...HEAD
[1.0.0]: https://github.com/abedra/libvault/compare/0.65.1...1.0.0
[0.65.1]: https://github.com/abedra/libvault/compare/0.65.0...0.65.1
[0.65.0]: https://github.com/abedra/libvault/compare/0.64.0...0.65.0
[0.64.0]: https://github.com/abedra/libvault/compare/0.63.0...0.64.0
