cmake_minimum_required(VERSION 3.14)
project(smc VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(smc STATIC src/smc.cpp)

target_include_directories(smc PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

if(UNIX AND NOT APPLE)
    target_link_libraries(smc PUBLIC rt)
endif()

if(WIN32)
    # WaitOnAddress / WakeByAddressAll живут в synchronization.
    target_link_libraries(smc PUBLIC synchronization)
endif()

add_executable(smc_writer tests/smc_writer.cpp)
target_link_libraries(smc_writer PRIVATE smc)

add_executable(smc_reader tests/smc_reader.cpp)
target_link_libraries(smc_reader PRIVATE smc)

add_executable(smc_vuln_tests tests/smc_vuln_tests.cpp)
target_link_libraries(smc_vuln_tests PRIVATE smc)
if(UNIX AND NOT APPLE)
    target_link_libraries(smc_vuln_tests PRIVATE pthread)
endif()

add_executable(smc_domain_tests tests/smc_domain_tests.cpp)
target_link_libraries(smc_domain_tests PRIVATE smc)
if(UNIX AND NOT APPLE)
    target_link_libraries(smc_domain_tests PRIVATE pthread)
endif()

enable_testing()
add_test(NAME smc_vuln_tests COMMAND smc_vuln_tests)
add_test(NAME smc_domain_tests COMMAND smc_domain_tests)
