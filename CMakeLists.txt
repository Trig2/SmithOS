cmake_minimum_required(VERSION 3.16)
project(SmithOS
    VERSION 0.1.0
    LANGUAGES CXX
)

# Enable CTest and register tests added by subdirectories.
include(CTest)
find_package(Threads REQUIRED)

set(SMITHOS_VERSION_MAJOR 0)
set(SMITHOS_VERSION_MINOR 1)
set(SMITHOS_VERSION_PATCH 0)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -Wpedantic -Werror=return-type")

# Dependencies
find_package(SQLite3 REQUIRED)
find_package(DBus1 REQUIRED)
find_package(GTest REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(POLKIT_GOBJECT_1 REQUIRED polkit-gobject-1)
pkg_check_modules(SYSTEMD REQUIRED IMPORTED_TARGET libsystemd)

include_directories(
    ${CMAKE_SOURCE_DIR}/core/include
    ${CMAKE_SOURCE_DIR}/storage/include
    ${CMAKE_SOURCE_DIR}/ipc/include
    ${CMAKE_SOURCE_DIR}/system/include
    ${CMAKE_SOURCE_DIR}/security/include
    ${CMAKE_SOURCE_DIR}/managers/include
    ${CMAKE_SOURCE_DIR}/runtime/include
)

add_subdirectory(core)
add_subdirectory(storage)
add_subdirectory(ipc)
add_subdirectory(system)
add_subdirectory(security)
add_subdirectory(managers)
add_subdirectory(runtime)
add_subdirectory(tests)
