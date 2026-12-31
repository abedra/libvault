# libvault agent guidelines

## Project context

- libvault is a C++17 client library for HashiCorp Vault. The public API is
  declared in `include/VaultClient.h` in the `Vault` namespace. Implementations
  live in `src/auth/`, `src/domain/`, `src/engines/`, `src/support/`, and
  `src/system/`.
- CMake 3.21 or later builds the `vault` library. libcurl is a public dependency.
  Catch2 is fetched through CMake for tests, and nlohmann/json is vendored in
  `lib/json.hpp` for internal serialization.
- Preserve C++17, portability across Linux and Windows, and compatibility with
  existing callers, including the public header, exported symbols, and ABI.
  Consult `UPGRADING.md` and `CHANGELOG.md` when changing public behavior.
- Keep CMake consumers working through `find_package(libvault)`,
  `libvault::vault`, `pkg-config vault`, and `add_subdirectory` or `FetchContent`.
  Preserve shared and static library support and the installed include path.

## Development workflow

- Read the relevant public declarations, implementation, and existing tests
  before making changes. Follow the existing conventions, use clear types,
  prefer RAII, and keep changes focused on the requested behavior.
- Format changed C++ source and headers with the checked-in `.clang-format`
  (LLVM style). CI checks them with clang-format 21. Avoid unrelated formatting
  and edits to vendored dependencies.
- Keep new implementation files and tests registered in `CMakeLists.txt`.
  Preserve the `LIBVAULT_*` build options and the existing dependency setup.
- Add focused regression tests for fixes and new behavior. Update public
  documentation, examples, feature support tables, and the changelog when
  relevant to the change.
- Keep build outputs, generated configuration, tokens, and local credentials
  out of commits. Use the repository's existing release conventions. Commit,
  push, tag, or publish only when requested.

## Vault API and security

- Consult the [Vault API documentation](https://developer.hashicorp.com/vault/api-docs)
  for the endpoint, HTTP method, authentication requirements, parameters,
  response format, version, and edition. Verify custom mount paths and
  namespace behavior, including the distinct KV v1 and v2 paths.
- Reuse `Vault::Client::getUrl`, the mount and query helpers in `src/support/`,
  `HttpConsumer`, and the JSON serialization helpers. Preserve path and query
  encoding, typed parameters, and support for binary request bodies where
  applicable.
- Preserve the public `std::optional` response and error callback conventions,
  authenticated and unauthenticated request behavior, and token and namespace
  propagation. Account for empty responses, failed requests, malformed JSON,
  and all supported success status codes.
- Preserve authentication strategy ownership and copy behavior, TLS certificate
  and hostname verification, and explicit TLS configuration. Avoid weakening
  security defaults or exposing tokens, credentials, private keys, or secret
  payloads in new logs, errors, fixtures, or examples.
- Check libcurl calls for the expected option and response types, resource
  lifetime, and Windows LLP64 portability. Preserve `LIBVAULT_BUILDING` and
  `LIBVAULT_STATIC` handling for Windows DLL and static library consumers.
- Treat Vault Enterprise-only features and post-quantum cryptography according
  to their documented server and TLS library requirements.

## Verification

Run the ordinary build and Catch2 unit tests from the repository root:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_COMPILE_WARNING_AS_ERROR=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

- Use `test/test.cpp` and its mock clients to exercise request methods, URLs,
  bodies, authentication, and error handling without a live server. For
  integration behavior, use the tests under `test/integration/` and their
  shared helpers.
- Run the relevant integration tests against disposable local services. The
  README and `.github/workflows/cmake.yml` describe Docker Compose,
  `script/bootstrap`, `.env`, and `-DLIBVAULT_BUILD_INTEGRATION_TESTS=ON`.
  The tests use Vault, PostgreSQL, RabbitMQ, OpenLDAP, and a TLS-enabled Vault;
  they can modify mounts, credentials, and other server state.
- Enterprise tests require `-DLIBVAULT_BUILD_ENTERPRISE_TESTS=ON`, the separate
  Enterprise Compose profile, and a valid license. Use `ctest -R '^Enterprise:'`
  as documented. Never point the test suite at a production Vault.
- For build and packaging changes, check the installed CMake and pkg-config
  consumer and the `add_subdirectory` consumer under `test/package/`.
  Build examples with `-DLIBVAULT_BUILD_EXAMPLES=ON` when relevant.
- CI exercises GCC and Clang, MinGW and MSVC, static and shared Windows builds,
  sanitizers, examples, formatting, packaging, and integration tests. Use its
  commands as a reference, report tests actually run and any limitations, and
  review the final diff with `git diff --check`.

## Dependency maintenance

- `.github/dependabot.yml` monitors GitHub Actions, the development Compose
  images, and the OpenLDAP Dockerfile. Review related image updates against
  the integration and optional Enterprise jobs.
- Review Catch2's CMake `GIT_TAG`, vendored JSON code, and OS-provided libcurl
  and other system packages separately when updating dependencies. Keep the
  build, CI, and documented prerequisites consistent.

## Maintaining agent instructions

This file is the shared repository guidance. Keep tool-specific instruction
files focused on loading or referring to these guidelines so that assistants
receive consistent instructions.
