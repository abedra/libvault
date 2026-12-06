# Upgrading to libvault 1.0

libvault 1.0 removes every method that 0.x marked `[[deprecated]]`, except the
two Google Cloud methods described [below](#methods-that-stay). Each removed
method has a replacement that is already available in 0.65, so you can move to
the replacements now and upgrade to 1.0 without further changes.

To find the calls you need to change, build your project against 0.65 with
deprecation warnings turned on (they are on by default in GCC and Clang). Each
warning names the replacement. To make the build stop at the first one, add
`-Werror=deprecated-declarations`.

1.0 also changes the ABI, so programs built against 0.x must be rebuilt.

## Methods that took an argument Vault ignores

The requests these methods sent were correct, but the extra argument was never
used. Drop it.

| Removed | Use instead |
| --- | --- |
| `Sys::Cors::read(path)` | `Sys::Cors::read()` |
| `Sys::Cors::configure(path, parameters)` | `Sys::Cors::configure(parameters)` |
| `Sys::Cors::del(path)` | `Sys::Cors::del()` |
| `Sys::Mfa::Duo::del(path, parameters)` | `Sys::Mfa::Duo::del(path)` |
| `Sys::Mfa::Okta::del(path, parameters)` | `Sys::Mfa::Okta::del(path)` |
| `Sys::Mfa::PingId::del(path, parameters)` | `Sys::Mfa::PingId::del(path)` |
| `Sys::Mfa::Totp::del(path, parameters)` | `Sys::Mfa::Totp::del(path)` |
| `Identity::Entity::listByName(path)` | `Identity::Entity::listByName()` |
| `Identity::Group::listByName(path)` | `Identity::Group::listByName()` |
| `Identity::IdentityTokens::introspectSignedIdToken(path, parameters)` | `Identity::IdentityTokens::introspectSignedIdToken(parameters)` |

## Methods whose request was incomplete

These sent a request that Vault rejects or misreads. The replacements take
what the endpoint needs.

| Removed | Use instead |
| --- | --- |
| `AppRole::tidy(role)` | `AppRole::tidySecretIds()`. Before 0.65, `tidy(role)` created a secret ID instead of tidying. |
| `JwtOidc::oidcCallback()` | `JwtOidc::oidcCallback(query)`, with `state`, `code` and `client_nonce` |
| `Kmip::lookupCredential(scope, role)` | `Kmip::lookupCredential(scope, role, query)`, with `serial_number` |

## Endpoints Vault removed

These endpoints no longer exist in any supported Vault version.

| Removed | Use instead |
| --- | --- |
| `Sys::License::read()` | `Sys::License::status()` |
| `Sys::License::install(parameters)` | Nothing: Vault loads licenses from `license_path` or `VAULT_LICENSE` (removed in Vault 1.11) |
| `Sys::Counters::requests()` | `Sys::Counters::activity()` or `activityMonthly()` |
| `Sys::Counters::tokens()` | `Sys::Counters::activity()` or `activityMonthly()` |
| `SSH::createKey`, `updateKey`, `deleteKey` | Nothing: SSH dynamic keys were removed in Vault 1.13. Use signed certificates or one-time passwords. |

## Endpoints Vault renamed or deprecated

| Removed | Use instead |
| --- | --- |
| `AWS::Auth::crateRole` | `createRole` |
| `AWS::Auth::configureIdentityWhitelistTidy` | `configureIdentityAccessListTidy` |
| `AWS::Auth::readIdentityWhitelistTidy` | `readIdentityAccessListTidy` |
| `AWS::Auth::deleteIdentityWhitelistTidy` | `deleteIdentityAccessListTidy` |
| `AWS::Auth::configureRoleTagBlacklistTidy` | `configureRoleTagDenyListTidy` |
| `AWS::Auth::readRoleTagBlacklistTidy` | `readRoleTagDenyListTidy` |
| `AWS::Auth::deleteRoleTagBlacklistTidy` | `deleteRoleTagDenyListTidy` |
| `AWS::Auth::blacklistRoleTag` | `denyRoleTag` |
| `AWS::Auth::readRoleTagBlacklist` | `readRoleTagDenyList` |
| `AWS::Auth::listBlacklistTags` | `listRoleTagDenyList` |
| `AWS::Auth::deleteBlacklistTags` | `deleteRoleTagDenyList` |
| `AWS::Auth::tidyBlacklistTags` | `tidyRoleTagDenyList` |
| `AWS::Auth::readIdentityWhitelist` | `readIdentityAccessList` |
| `AWS::Auth::listIdentityWhitelist` | `listIdentityAccessList` |
| `AWS::Auth::deleteIdentityWhitelist` | `deleteIdentityAccessList` |
| `AWS::Auth::tidyIdentityWhitelist` | `tidyIdentityAccessList` |

## Methods that stay

`GoogleCloud::Secrets::generateSecretToken(roleset)` and
`generateSecretKey(roleset)` call `gcp/token/:roleset` and `gcp/key/:roleset`,
which Vault has deprecated but still serves. They remain in 1.0 and will be
removed only after Vault removes the endpoints. They still carry a deprecation
warning; `generateRolesetToken(roleset)` and `generateRolesetKey(roleset)` are
the preferred replacements.

## CMake options

Setting one of these now stops CMake with an error that names its
replacement, instead of being ignored.

| Removed | Use instead |
| --- | --- |
| `ENABLE_TEST` | `LIBVAULT_BUILD_TESTS` |
| `ENABLE_INTEGRATION_TEST` | `LIBVAULT_BUILD_INTEGRATION_TESTS` |
| `ENABLE_COVERAGE` | `LIBVAULT_ENABLE_COVERAGE` |
| `INSTALL` | `LIBVAULT_INSTALL` |
| `LINK_CURL` | Nothing: curl is always linked |
