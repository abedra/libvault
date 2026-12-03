# Builds a tiny program against libvault to check that it can be consumed.
#   -DLIBVAULT_SOURCE_DIR=<path>  use add_subdirectory on a source tree
#   otherwise                      use find_package on an installed libvault
cmake_minimum_required(VERSION 3.21)
project(libvault_package_test LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(LIBVAULT_SOURCE_DIR)
  add_subdirectory(${LIBVAULT_SOURCE_DIR} libvault)
  if(TARGET libvault_test)
    message(FATAL_ERROR "libvault tests should be off as a subproject")
  endif()
  set(LIBVAULT_INCLUDE_PREFIX OFF)
else()
  find_package(libvault REQUIRED)
  set(LIBVAULT_INCLUDE_PREFIX ON)
endif()

add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE libvault::vault)
if(LIBVAULT_INCLUDE_PREFIX)
  target_compile_definitions(consumer PRIVATE LIBVAULT_INCLUDE_PREFIX)
endif()
