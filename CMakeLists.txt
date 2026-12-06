cmake_minimum_required(VERSION 3.21)
project(
  vault
  VERSION 0.65.1
  DESCRIPTION "Vault library for C++"
  LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_WINDOWS_EXPORT_ALL_SYMBOLS ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Options that only make sense when building libvault itself (tests, install)
# default to OFF when it is pulled in with add_subdirectory or FetchContent.
option(LIBVAULT_BUILD_TESTS "Build the unit tests" ${PROJECT_IS_TOP_LEVEL})
option(LIBVAULT_BUILD_INTEGRATION_TESTS
       "Build the integration tests (requires a running Vault)" OFF)
option(
  LIBVAULT_BUILD_ENTERPRISE_TESTS
  "Build the integration tests that need Vault Enterprise (and a license)" OFF)
option(LIBVAULT_ENABLE_COVERAGE "Enable gcov code coverage" OFF)
option(LIBVAULT_INSTALL "Generate install targets" ${PROJECT_IS_TOP_LEVEL})
option(LIBVAULT_BUILD_EXAMPLES "Build the example programs" OFF)
option(BUILD_SHARED_LIBS "Build vault as a shared library" ON)

# Map the pre-0.64 option names onto the new ones so existing build scripts
# keep working, with a warning.
foreach(
  pair IN
  ITEMS "ENABLE_TEST:LIBVAULT_BUILD_TESTS"
        "ENABLE_INTEGRATION_TEST:LIBVAULT_BUILD_INTEGRATION_TESTS"
        "ENABLE_COVERAGE:LIBVAULT_ENABLE_COVERAGE" "INSTALL:LIBVAULT_INSTALL")
  string(REPLACE ":" ";" pair "${pair}")
  list(GET pair 0 old)
  list(GET pair 1 new)
  if(DEFINED ${old})
    message(DEPRECATION "${old} is deprecated, use ${new} instead")
    set(${new} ${${old}} CACHE BOOL "" FORCE)
  endif()
endforeach()
if(DEFINED LINK_CURL)
  message(DEPRECATION "LINK_CURL is deprecated and ignored: curl is always linked")
endif()

include(GNUInstallDirs)

find_package(CURL REQUIRED)

add_library(
  vault
  include/VaultClient.h
  src/auth/AliCloud.cpp
  src/auth/AppRole.cpp
  src/auth/AWS.cpp
  src/auth/Azure.cpp
  src/auth/CloudFoundry.cpp
  src/auth/GitHub.cpp
  src/auth/GoogleCloud.cpp
  src/auth/JwtOidc.cpp
  src/auth/Kerberos.cpp
  src/auth/Kubernetes.cpp
  src/auth/Ldap.cpp
  src/auth/OCI.cpp
  src/auth/Okta.cpp
  src/auth/Radius.cpp
  src/auth/Saml.cpp
  src/auth/Tls.cpp
  src/auth/UserPass.cpp
  src/auth/strategies/AppRoleStrategy.cpp
  src/auth/strategies/JwtStrategy.cpp
  src/auth/strategies/LdapStrategy.cpp
  src/auth/strategies/TlsStrategy.cpp
  src/auth/strategies/WrappedSecretAppRoleStrategy.cpp
  src/domain/VaultClient.cpp
  src/domain/ConfigBuilder.cpp
  src/engines/ActiveDirectory.cpp
  src/engines/AliCloud.cpp
  src/engines/AWS.cpp
  src/engines/Azure.cpp
  src/engines/Consul.cpp
  src/engines/Cubbyhole.cpp
  src/engines/Database.cpp
  src/engines/GoogleCloud.cpp
  src/engines/GoogleCloudKms.cpp
  src/engines/identity/Entity.cpp
  src/engines/identity/EntityAlias.cpp
  src/engines/identity/Group.cpp
  src/engines/identity/GroupAlias.cpp
  src/engines/identity/IdentityTokens.cpp
  src/engines/identity/Lookup.cpp
  src/engines/identity/Mfa.cpp
  src/engines/identity/OidcProvider.cpp
  src/engines/KeyManagement.cpp
  src/engines/KeyValue.cpp
  src/engines/Kmip.cpp
  src/engines/KubernetesSecrets.cpp
  src/engines/MongoDBAtlas.cpp
  src/engines/Nomad.cpp
  src/engines/OpenLDAP.cpp
  src/engines/Pki.cpp
  src/engines/RabbitMq.cpp
  src/engines/SSH.cpp
  src/engines/TerraformCloud.cpp
  src/engines/Totp.cpp
  src/engines/Transform.cpp
  src/engines/Transit.cpp
  src/support/Base64.cpp
  src/support/HttpClient.cpp
  src/support/HttpConsumer.cpp
  src/system/auth/Auth.cpp
  src/system/audit/Audit.cpp
  src/system/auditing/Auditing.cpp
  src/system/config/ControlGroup.cpp
  src/system/config/Cors.cpp
  src/system/config/CustomMessages.cpp
  src/system/config/DefaultAuth.cpp
  src/system/config/UI.cpp
  src/system/counters/Counters.cpp
  src/system/generate_recovery_token/GenerateRecoveryToken.cpp
  src/system/generate_root/GenerateRoot.cpp
  src/system/init/Init.cpp
  src/system/leases/Leases.cpp
  src/system/locked_users/LockedUsers.cpp
  src/system/loggers/Loggers.cpp
  src/system/managed_keys/ManagedKeys.cpp
  src/system/license/License.cpp
  src/system/mfa/Duo.cpp
  src/system/mfa/Mfa.cpp
  src/system/mfa/Okta.cpp
  src/system/mfa/PingId.cpp
  src/system/mfa/Totp.cpp
  src/system/mounts/Mounts.cpp
  src/system/namespaces/Namespaces.cpp
  src/system/oauth/OAuthResourceServer.cpp
  src/system/plugins/Plugins.cpp
  src/system/plugins/PluginPins.cpp
  src/system/plugins/PluginRuntimes.cpp
  src/system/policy/Policy.cpp
  src/system/policies/Policies.cpp
  src/system/policies/ACL.cpp
  src/system/policies/EGP.cpp
  src/system/policies/Password.cpp
  src/system/policies/RGP.cpp
  src/system/policies/Rotation.cpp
  src/system/pprof/Pprof.cpp
  src/system/quotas/Quotas.cpp
  src/system/raw/Raw.cpp
  src/system/rekey/Rekey.cpp
  src/system/rekey/RekeyRecoveryKey.cpp
  src/system/replication/Replication.cpp
  src/system/sealwrap/Sealwrap.cpp
  src/system/storage/Raft.cpp
  src/system/sync/Sync.cpp
  src/system/tools/Tools.cpp
  src/system/Sys.cpp
  src/auth/Tokens.cpp)

add_library(libvault::vault ALIAS vault)

if(WIN32)
  set_target_properties(vault PROPERTIES RUNTIME_OUTPUT_NAME "VaultClient")
endif()

target_include_directories(
  vault PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
               $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_include_directories(vault PRIVATE src)
target_include_directories(vault SYSTEM PRIVATE lib)

# On Windows the header marks classes dllexport while building the DLL and
# dllimport for its users; a static library needs neither, and says so to
# its users too.
target_compile_definitions(vault PRIVATE LIBVAULT_BUILDING)
get_target_property(LIBVAULT_TYPE vault TYPE)
if(LIBVAULT_TYPE STREQUAL "STATIC_LIBRARY")
  target_compile_definitions(vault PUBLIC LIBVAULT_STATIC)
  set(LIBVAULT_PC_CFLAGS " -DLIBVAULT_STATIC")
endif()

# The public header includes <curl/curl.h>, so curl is a public dependency.
target_link_libraries(vault PUBLIC CURL::libcurl)

# While libvault is 0.x, a minor release may break the ABI, so the minor
# version is part of the soname (libvault.so.0.65).
set_target_properties(
  vault
  PROPERTIES VERSION ${PROJECT_VERSION}
             SOVERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}
             PUBLIC_HEADER "include/VaultClient.h")

if(MSVC)
  set(LIBVAULT_WARNINGS /W4)
else()
  set(LIBVAULT_WARNINGS -Wall -Wextra -Wpedantic)
endif()
target_compile_options(vault PRIVATE ${LIBVAULT_WARNINGS})

if(LIBVAULT_ENABLE_COVERAGE)
  target_compile_options(vault PRIVATE --coverage)
  target_link_options(vault PUBLIC --coverage)
endif()

if(LIBVAULT_INSTALL)
  include(CMakePackageConfigHelpers)

  install(
    TARGETS vault
    EXPORT libvaultTargets
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/libvault)

  install(
    EXPORT libvaultTargets
    NAMESPACE libvault::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/libvault)

  configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/VaultConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/libvaultConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/libvault)

  # 0.x releases are not compatible with each other.
  write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/libvaultConfigVersion.cmake
    COMPATIBILITY SameMinorVersion)

  install(FILES "${CMAKE_CURRENT_BINARY_DIR}/libvaultConfig.cmake"
                "${CMAKE_CURRENT_BINARY_DIR}/libvaultConfigVersion.cmake"
          DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/libvault")

  # Make vault.pc relocatable: derive its paths from its own location, so it
  # stays correct when installed with `cmake --install --prefix`.
  set(LIBVAULT_PC_PREFIX "\${pcfiledir}")
  if(NOT IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
    file(RELATIVE_PATH LIBVAULT_PC_RELATIVE_PREFIX
         "/root/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "/root")
    string(REGEX REPLACE "/$" "" LIBVAULT_PC_RELATIVE_PREFIX
                         "${LIBVAULT_PC_RELATIVE_PREFIX}")
    string(APPEND LIBVAULT_PC_PREFIX "/${LIBVAULT_PC_RELATIVE_PREFIX}")
  endif()
  foreach(dir LIBDIR INCLUDEDIR)
    if(IS_ABSOLUTE "${CMAKE_INSTALL_${dir}}")
      set(LIBVAULT_PC_${dir} "${CMAKE_INSTALL_${dir}}")
    else()
      set(LIBVAULT_PC_${dir} "\${prefix}/${CMAKE_INSTALL_${dir}}")
    endif()
  endforeach()
  configure_file(vault.pc.in vault.pc @ONLY)
  install(FILES "${CMAKE_CURRENT_BINARY_DIR}/vault.pc"
          DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig")
endif()

if(LIBVAULT_BUILD_EXAMPLES)
  add_subdirectory(example)
endif()

if(LIBVAULT_BUILD_TESTS)
  include(FetchContent)
  FetchContent_Declare(
    Catch2
    GIT_SHALLOW TRUE
    GIT_REPOSITORY https://github.com/catchorg/Catch2.git
    GIT_TAG v3.16.1)
  # Build Catch2 statically whatever BUILD_SHARED_LIBS says: a shared Catch2
  # lands outside the test executables' directory, so Windows can't find it.
  set(LIBVAULT_SAVED_BUILD_SHARED_LIBS ${BUILD_SHARED_LIBS})
  set(BUILD_SHARED_LIBS OFF)
  FetchContent_MakeAvailable(Catch2)
  set(BUILD_SHARED_LIBS ${LIBVAULT_SAVED_BUILD_SHARED_LIBS})
  list(APPEND CMAKE_MODULE_PATH ${catch2_SOURCE_DIR}/extras)

  include(CTest)
  include(Catch)

  add_executable(libvault_test test/test.cpp)
  target_link_libraries(libvault_test PRIVATE vault Catch2::Catch2WithMain)
  target_compile_options(libvault_test PRIVATE ${LIBVAULT_WARNINGS})
  catch_discover_tests(libvault_test)

  if(LIBVAULT_BUILD_INTEGRATION_TESTS)
    add_executable(
      libvault_integration_test
      test/integration/TestHelpers.h
      test/integration/AppRoleTests.cpp
      test/integration/AuthAdditionsTests.cpp
      test/integration/AuthCoverageTests.cpp
      test/integration/TlsTests.cpp
      test/integration/LdapTests.cpp
      test/integration/engines/KeyValueTests.cpp
      test/integration/AuthenticationStrategies.cpp
      test/integration/engines/TransitTests.cpp
      test/integration/system/SysTests.cpp
      test/integration/system/SysAdditionsTests.cpp
      test/integration/system/SysCoverageTests.cpp
      test/integration/system/AuthTests.cpp
      test/integration/engines/TotpTests.cpp
      test/integration/engines/CubbyholeTests.cpp
      test/integration/engines/PkiTests.cpp
      test/integration/engines/RabbitMqTests.cpp
      test/integration/engines/DatabaseTests.cpp
      test/integration/engines/EngineAdditionsTests.cpp
      test/integration/engines/EngineCoverageTests.cpp
      test/integration/engines/IdentityCoverageTests.cpp
      test/integration/engines/CryptoCoverageTests.cpp
      test/integration/TokensTests.cpp)
    target_include_directories(libvault_integration_test SYSTEM PRIVATE lib)
    target_link_libraries(libvault_integration_test
                          PRIVATE vault Catch2::Catch2WithMain)
    catch_discover_tests(libvault_integration_test)
  endif()

  if(LIBVAULT_BUILD_ENTERPRISE_TESTS)
    add_executable(
      libvault_enterprise_test
      test/integration/TestHelpers.h
      test/integration/enterprise/TransitPostQuantumTests.cpp)
    target_include_directories(libvault_enterprise_test SYSTEM PRIVATE lib)
    target_link_libraries(libvault_enterprise_test PRIVATE vault
                                                           Catch2::Catch2WithMain)
    catch_discover_tests(libvault_enterprise_test)
  endif()
endif()
