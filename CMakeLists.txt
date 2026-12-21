cmake_minimum_required(VERSION 3.20)
project(grit C)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_compile_options(-Wall -Wextra -Wpedantic -Werror=implicit-function-declaration -pthread -fstack-protector-strong)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/src)

find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SQLITE3 REQUIRED IMPORTED_TARGET sqlite3)

set(CORE_SOURCES src/core/watcher.c src/core/tracker.c src/db/db.c)

add_executable(grit src/main.c ${CORE_SOURCES})
target_link_libraries(grit PRIVATE Threads::Threads PkgConfig::SQLITE3)

option(BUILD_TESTS "Build the test programs" ON)
if(BUILD_TESTS)
    enable_testing()
    # Tests read src/db/schema.sql, so they run from the repository root.
    foreach(name watcher_guard watcher_tail log_parser tracker redaction db pipeline)
        add_executable(grit_test_${name} tests/test_${name}.c ${CORE_SOURCES} src/mentor/command_guard.c)
        target_link_libraries(grit_test_${name} PRIVATE Threads::Threads PkgConfig::SQLITE3)
        target_compile_options(grit_test_${name} PRIVATE -UNDEBUG)   # tests are asserts: keep them in Release too
        add_test(NAME ${name} COMMAND grit_test_${name} WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    endforeach()
    add_executable(grit_test_command_guard tests/test_command_guard.c src/mentor/command_guard.c)
    target_compile_options(grit_test_command_guard PRIVATE -UNDEBUG)
    add_test(NAME command_guard COMMAND grit_test_command_guard WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
endif()
