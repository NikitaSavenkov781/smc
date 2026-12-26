cmake_minimum_required(VERSION 3.14)
project(smc VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(smc STATIC src/smc.cpp src/smc_registry.cpp)

target_include_directories(smc PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
# Инспектор показывает время записи; все цели этой сборки должны видеть одно поле timestamp.
target_compile_definitions(smc PUBLIC SMC_ENABLE_TIMESYNC)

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

add_executable(smc_string_alice examples/smc_string_alice.cpp)
target_link_libraries(smc_string_alice PRIVATE smc)
if(UNIX AND NOT APPLE)
    target_link_libraries(smc_string_alice PRIVATE pthread)
endif()

add_executable(smc_string_bob examples/smc_string_bob.cpp)
target_link_libraries(smc_string_bob PRIVATE smc)
if(UNIX AND NOT APPLE)
    target_link_libraries(smc_string_bob PRIVATE pthread)
endif()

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

add_executable(smc_codec_tests tests/smc_codec_tests.cpp)
target_link_libraries(smc_codec_tests PRIVATE smc)

add_executable(smc_discovery_tests tests/smc_discovery_tests.cpp)
target_link_libraries(smc_discovery_tests PRIVATE smc)
if(UNIX AND NOT APPLE)
    target_link_libraries(smc_discovery_tests PRIVATE pthread)
endif()

add_executable(smc_agent agent/smc_agent.cpp)
target_link_libraries(smc_agent PRIVATE smc)
if(WIN32)
    target_link_libraries(smc_agent PRIVATE ws2_32)
endif()
add_custom_command(TARGET smc_agent POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            ${CMAKE_CURRENT_SOURCE_DIR}/agent/index.html
            $<TARGET_FILE_DIR:smc_agent>/index.html)

enable_testing()
add_test(NAME smc_vuln_tests COMMAND smc_vuln_tests)
add_test(NAME smc_domain_tests COMMAND smc_domain_tests)
add_test(NAME smc_codec_tests COMMAND smc_codec_tests)
add_test(NAME smc_discovery_tests COMMAND smc_discovery_tests)
