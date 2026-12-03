# Example programs. Built with -DLIBVAULT_BUILD_EXAMPLES=ON; they need a
# running Vault (see the README's Vault Setup section) to do anything useful.

function(libvault_add_example name dir)
  add_executable(example_${name} ${dir}/example.cpp)
  target_link_libraries(example_${name} PRIVATE vault ${ARGN})
  target_compile_options(example_${name} PRIVATE ${LIBVAULT_WARNINGS})
  set_target_properties(example_${name} PROPERTIES OUTPUT_NAME ${name})
endfunction()

libvault_add_example(audit administration/audit)
libvault_add_example(auth administration/auth)
libvault_add_example(mounts administration/mounts)
libvault_add_example(system administration/system)
libvault_add_example(approle authentication/approle)
libvault_add_example(key_value secrets/key_value)
libvault_add_example(pki_custom_path secrets/pki/custom_path)
libvault_add_example(pki_default_path secrets/pki/default_path)

# The JWT example signs tokens with the vendored jwt-cpp, which needs OpenSSL.
find_package(OpenSSL)
if(OpenSSL_FOUND)
  libvault_add_example(jwt authentication/jwt OpenSSL::Crypto)
  # The vendored jwt.h is third-party code that predates OpenSSL 3: don't fail
  # the build on its warnings, and silence the OpenSSL deprecations.
  set_target_properties(example_jwt PROPERTIES COMPILE_WARNING_AS_ERROR OFF)
  if(NOT MSVC)
    target_compile_options(example_jwt PRIVATE -Wno-deprecated-declarations)
  endif()
else()
  message(STATUS "OpenSSL not found: skipping the jwt example")
endif()

# The Postgres example queries the database with libpqxx.
find_package(PkgConfig)
if(PkgConfig_FOUND)
  pkg_check_modules(PQXX IMPORTED_TARGET libpqxx)
endif()
if(PQXX_FOUND)
  libvault_add_example(postgres secrets/postgres PkgConfig::PQXX)
else()
  message(STATUS "libpqxx not found: skipping the postgres example")
endif()
